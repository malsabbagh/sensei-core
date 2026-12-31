"""Optional local persistence for pinned knowledge graphs."""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from time import monotonic

from .. import privacy
from . import _index_store as store
from ._extract import (
    _GRAMMAR,
    _MAX,
    _git,
    _listed,
    _normalize_documents,
    _path,
    _pin,
    _sizes,
    build_graph,
)
from ._records import (
    EXTRACTOR_VERSION,
    RESOLUTION_VERSION,
    Edge,
    Fact,
    File,
    Gap,
    Graph,
    Limits,
    Snapshot,
    Span,
    digest,
)

_DEFAULT_LIMITS = Limits()
_SCHEMA = 1
_HISTORY = 4
_LABEL = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_DIGEST = re.compile(r"[a-f0-9]{64}")
_RETRYABLE = {"invalid_pin", "git_unavailable", "blob_unavailable"}


class IndexError(ValueError):
    """Invalid invocation or pin. The message is a fixed reason code."""


@dataclass(frozen=True)
class Grant:
    """A host-authorized, current exact path grant for one trust partition."""

    trust_domain: str
    repository_id: str
    policy_digest: str
    paths: tuple[str, ...]


@dataclass(frozen=True)
class IndexResult:
    graph: Graph
    report: dict


@dataclass(frozen=True)
class _Request:
    repository: Path
    commit: str
    tree: str
    paths: tuple[str, ...]
    limits: Limits
    module_roots: tuple[str, ...]
    documents: tuple
    identity: str
    inventory: dict
    inventory_digest: str


def _authorize(repository, commit, tree, grant, limits, module_roots, documents, policy):
    if (
        type(grant) is not Grant
        or not all(type(value) is str and _LABEL.fullmatch(value) for value in (
            grant.trust_domain, grant.repository_id,
        ))
        or type(grant.policy_digest) is not str or not _DIGEST.fullmatch(grant.policy_digest)
        or type(grant.paths) is not tuple or not grant.paths
        or type(limits) is not Limits or any(
            type(value) is not int or not 0 < value <= getattr(_MAX, key)
            for key, value in vars(limits).items()
        )
        or len(grant.paths) > limits.max_files or not all(map(_path, grant.paths))
    ):
        raise IndexError("invalid_grant")
    if not _pin(commit) or not _pin(tree) or len(commit) != len(tree):
        raise IndexError("invalid_pin")
    if type(module_roots) is not tuple or len(module_roots) > 16 or not all(
        _path(root) or root == "." for root in module_roots
    ):
        raise IndexError("invalid_module_roots")
    paths = tuple(sorted(set(grant.paths)))
    roots = tuple(sorted(set(module_roots), key=lambda root: (-len(root), root)))
    documents, invalid = _normalize_documents(documents, set(paths), limits)
    if invalid:
        raise IndexError("invalid_document_grant")
    if policy is not None:
        privacy.validate_policy(policy)
    try:
        root = Path(repository).resolve(strict=True)
        if not ((root / ".git").exists() or (root / "objects").is_dir()):
            raise IndexError("invalid_repository")
        deadline = monotonic() + 30
        common = Path(_git(
            root, deadline, "rev-parse", "--path-format=absolute", "--git-common-dir",
        ).decode().rstrip("\n")).resolve(strict=True)
        info = common.stat()
        entries = _listed(root, deadline, commit, tree, paths)
        sizes = _sizes(root, deadline, entries)
    except IndexError:
        raise
    except (OSError, RuntimeError, ValueError):
        raise IndexError("unverified_pin") from None
    key = digest((
        str(common), info.st_dev, info.st_ino, grant.trust_domain, grant.repository_id,
        grant.policy_digest, paths, roots, tuple(asdict(doc) for doc in documents),
        asdict(limits), EXTRACTOR_VERSION, RESOLUTION_VERSION, _GRAMMAR, sys.version_info[:3], policy,
    ))
    return _Request(
        root, commit, tree, paths, limits, roots, documents, key, entries, digest((entries, sizes)),
    )


class _Syntax(dict):
    def __init__(self, values):
        super().__init__(values)
        self.reads = Counter()
        self.writes = Counter()

    def get(self, key, default=None):
        self.reads[key] += 1
        return super().get(key, default)

    def __setitem__(self, key, value):
        self.writes[key] += 1
        super().__setitem__(key, value)

    def counters(self):
        hits = {key: count for key, count in (self.reads - self.writes).items() if key in self}
        total_hits = sum(hits.values())
        return {
            "syntax_hits": total_hits,
            "syntax_misses": sum(self.reads.values()) - total_hits,
            "reused_facts": sum(hits[key] * len(self[key]["facts"]) for key in hits),
        }


def _screen(records, policy):
    """Guard each schema record at the persistence sink within privacy budgets."""
    for key, value in records["syntax"].items():
        privacy.require_clean({"key": key, "syntax": value}, policy=policy)
    for item in records["snapshots"]:
        graph = item["graph"]
        privacy.require_clean(
            {key: value for key, value in item.items() if key != "graph"}, policy=policy,
        )
        privacy.require_clean(graph["snapshot"], policy=policy)
        for field in ("files", "edges", "reverse_edges", "gaps"):
            for start in range(0, len(graph[field]), 8):
                privacy.require_clean({field: graph[field][start:start + 8]}, policy=policy)


def _unpack(request, entry):
    data = entry["graph"]
    snapshot = Snapshot(
        request.commit, request.tree, digest(request.paths), request.module_roots, _GRAMMAR,
        EXTRACTOR_VERSION, RESOLUTION_VERSION, request.limits,
    )
    expected = asdict(snapshot)
    del expected["commit"]
    if digest(expected) != digest(data["snapshot"]):
        raise store.CacheMiss("cache_corrupt")
    files = []
    for record in data["files"]:
        fields = dict(record)
        if (
            fields["path"] not in request.inventory
            or request.inventory[fields["path"]][2] != fields["blob"]
            or fields["status"] not in ("covered", "incomplete", "unsupported")
        ):
            raise store.CacheMiss("cache_corrupt")
        fields["facts"] = tuple(
            Fact(**{**fact, "span": Span(**fact["span"])}) for fact in fields["facts"]
        )
        files.append(File(**fields))

    def edges(records):
        return tuple(Edge(**{**record, "span": Span(**record["span"])}) for record in records)

    graph = Graph(
        "", snapshot, tuple(files), edges(data["edges"]), edges(data["reverse_edges"]),
        tuple(Gap(**gap) for gap in data["gaps"]),
    )
    return replace(graph, identity=digest(asdict(graph)))


def _records(fd, request):
    records, size, published = store.read(fd, schema=_SCHEMA, key=request.identity)
    try:
        if set(records) != {"syntax", "snapshots"} or type(records["syntax"]) is not dict:
            raise ValueError
        syntax = records["syntax"]
        snapshots = records["snapshots"]
        if (
            type(snapshots) is not list or len(snapshots) > _HISTORY
            or any(
                type(item) is not dict or set(item) != {"commit", "tree", "inventory", "uses", "graph"}
                or not _pin(item["commit"]) or not _pin(item["tree"])
                or not _DIGEST.fullmatch(item["inventory"])
                or type(item["uses"]) is not list or not set(item["uses"]) <= syntax.keys()
                for item in snapshots
            )
            or any(not _DIGEST.fullmatch(key) or type(value) is not dict
                   or type(value.get("facts")) is not list for key, value in syntax.items())
        ):
            raise ValueError
        entry = next((item for item in snapshots if item["tree"] == request.tree), None)
        graph = _unpack(request, entry) if entry and entry["inventory"] == request.inventory_digest else None
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        raise store.CacheMiss("cache_corrupt") from None
    return records, graph, size, published


def _build(request, syntax=None):
    return build_graph(
        request.repository, commit=request.commit, tree=request.tree, paths=request.paths,
        limits=request.limits, module_roots=request.module_roots, documents=request.documents,
        syntax_cache=syntax,
    )


def _persist(fd, request, graph, syntax, previous, policy):
    if any(gap.code in _RETRYABLE for gap in graph.gaps):
        raise store.CacheMiss("incomplete_source")
    # Verify the pinned authorized objects again immediately before publication.
    deadline = monotonic() + 30
    try:
        entries = _listed(request.repository, deadline, request.commit, request.tree, request.paths)
        sizes = _sizes(request.repository, deadline, entries)
    except (OSError, ValueError):
        raise store.CacheMiss("source_changed") from None
    if digest((entries, sizes)) != request.inventory_digest:
        raise store.CacheMiss("source_changed")

    body = graph.to_dict()
    del body["identity"], body["snapshot"]["commit"]
    current = {
        "commit": request.commit, "tree": request.tree, "inventory": request.inventory_digest,
        "uses": sorted((syntax.reads.keys() | syntax.writes.keys()) & syntax.keys()), "graph": body,
    }
    older = [item for item in previous if item["tree"] != request.tree][:_HISTORY - 1]
    while True:
        snapshots = [current, *older]
        keys = sorted(set().union(*(item["uses"] for item in snapshots)))
        records = {"snapshots": snapshots, "syntax": {key: syntax[key] for key in keys}}
        try:
            return store.publish(
                fd, request.identity, _SCHEMA, records,
                screen=lambda packet: _screen(packet, policy),
            )
        except store.CacheMiss as exc:
            if str(exc) != "cache_capacity" or not older:
                raise
            older.pop()


def _report(graph, status, reason, size=0, published=None, **work):
    covered = sum(file.status == "covered" for file in graph.files)
    return {
        "status": status, "reason": reason, "bytes": size, "published_at": published,
        "files": len(graph.files), "covered": covered, "facts": sum(len(f.facts) for f in graph.files),
        "edges": len(graph.edges), "gaps": len(graph.gaps),
        "coverage": "incomplete" if graph.gaps else "complete", **work,
    }


def index(
    repository, *, commit, tree, grant, cache_parent=None, workspace_root=None, limits=_DEFAULT_LIMITS,
    module_roots=(".", "src"), documents=(), policy=None, no_cache=False, rebuild=False,
):
    """Build or load a derived graph after validating the host's current grant."""
    if no_cache and rebuild:
        raise IndexError("conflicting_cache_options")
    request = _authorize(repository, commit, tree, grant, limits, module_roots, documents, policy)
    return _index(
        request, cache_parent=cache_parent, workspace_root=workspace_root, policy=policy,
        no_cache=no_cache, rebuild=rebuild,
    )


def _index(request, *, cache_parent, workspace_root, policy, no_cache, rebuild=False):
    if no_cache:
        syntax = _Syntax({})
        graph = _build(request, syntax)
        return IndexResult(graph, _report(graph, "bypassed", "no_cache", **syntax.counters()))
    graph = None
    syntax = _Syntax({})
    try:
        root = store.cache_parent(cache_parent, workspace_root)
        with store.partition(root, request.identity, write=True, run_root=workspace_root) as fd:
            records = {"snapshots": [], "syntax": {}}
            reason = "rebuild" if rebuild else "tree_miss"
            if not rebuild:
                try:
                    records, graph, size, published = _records(fd, request)
                except store.CacheMiss as exc:
                    reason = str(exc)
                if graph is not None:
                    count = sum(len(file.facts) for file in graph.files)
                    return IndexResult(graph, _report(
                        graph, "hit", "tree_hit", size, published,
                        syntax_hits=0, syntax_misses=0, reused_facts=count,
                    ))
            syntax = _Syntax(records["syntax"])
            graph = _build(request, syntax)
            try:
                size = _persist(fd, request, graph, syntax, records["snapshots"], policy)
            except privacy.PrivacyError:
                return IndexResult(graph, _report(
                    graph, "refused", "privacy_refused", **syntax.counters(),
                ))
            _, _, published = store.read(fd, schema=_SCHEMA, key=request.identity)
            return IndexResult(graph, _report(
                graph, "stored", reason, size, published, **syntax.counters(),
            ))
    except store.CacheMiss as exc:
        reason = str(exc)
    if graph is None:
        graph = _build(request, syntax)
    return IndexResult(graph, _report(graph, "miss", reason, **syntax.counters()))


def inspect(
    repository, *, commit, tree, grant, cache_parent=None, workspace_root=None, limits=_DEFAULT_LIMITS,
    module_roots=(".", "src"), documents=(), policy=None,
):
    """Read aggregate status without creating roots, staging files or graph entries."""
    request = _authorize(repository, commit, tree, grant, limits, module_roots, documents, policy)
    try:
        root = store.cache_parent(cache_parent, workspace_root)
        with store.partition(root, request.identity, run_root=workspace_root) as fd:
            _, graph, size, published = _records(fd, request)
            if graph is None:
                return {"status": "miss", "reason": "tree_miss", "bytes": size}
            return _report(graph, "hit", "tree_hit", size, published)
    except store.CacheMiss as exc:
        return {"status": "miss", "reason": str(exc), "bytes": 0}


def prune(*, cache_parent=None, workspace_root=None, apply=False, remove_all=False):
    """Preview or apply cache-only cleanup."""
    try:
        root = store.cache_parent(cache_parent, workspace_root)
    except store.CacheMiss as exc:
        return {"status": str(exc), "entries": 0, "bytes": 0}
    return store.prune(root, apply=apply, remove_all=remove_all, run_root=workspace_root)


def refresh(
    repository, *, base_commit, base_tree, commit, tree, grant, cache_parent=None,
    workspace_root=None, limits=_DEFAULT_LIMITS, module_roots=(".", "src"), documents=(),
    policy=None, no_cache=False,
):
    """Refresh pinned facts and return impact under this consumer's current grant."""
    from ._index_impact import RefreshResult, compare

    target = _authorize(repository, commit, tree, grant, limits, module_roots, documents, policy)
    options = {
        "cache_parent": cache_parent, "workspace_root": workspace_root,
        "policy": policy, "no_cache": no_cache,
    }
    base = previous = None
    try:
        base = _authorize(
            repository, base_commit, base_tree, grant, limits, module_roots, target.documents,
            policy,
        )
    except IndexError as exc:
        if str(exc) != "unverified_pin":
            raise
    if base is not None:
        previous = _index(base, **options)
    result = _index(target, **options)
    impact = compare(base, previous.graph if previous else None, target, result.graph)
    work = {
        "base_status": previous.report["status"] if previous else "unverified",
        "base_syntax_misses": previous.report["syntax_misses"] if previous else 0,
        "inventory_changes": len(impact.changed_paths),
        "invalidated_files": len(impact.affected_paths),
        "recomputed_relationships": 0 if result.report["status"] == "hit" else (
            len(result.graph.edges) + sum(bool(gap.fact) for gap in result.graph.gaps)
        ),
        "impact_status": impact.status,
    }
    return RefreshResult(result.graph, {**result.report, **work}, impact)


def _root_arguments(parser):
    parser.add_argument("--cache-parent", help="Absolute physical parent for the private index")
    parser.add_argument("--workspace-root", help="Workspace root to keep separate from the index")


def _source_arguments(parser):
    for name in ("repo", "commit", "tree", "trust-domain", "repository-id", "policy-digest"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--allow", action="append", required=True, help="Authorized exact path")
    _root_arguments(parser)


def _settings(args):
    return {
        "commit": args.commit, "tree": args.tree,
        "grant": Grant(args.trust_domain, args.repository_id, args.policy_digest, tuple(args.allow)),
        "cache_parent": args.cache_parent, "workspace_root": args.workspace_root,
    }


def _run_cli(args):
    try:
        if args.index_command == "prune":
            report = prune(
                cache_parent=args.cache_parent, workspace_root=args.workspace_root,
                apply=args.apply, remove_all=args.remove_all,
            )
        elif args.index_command == "inspect":
            report = inspect(args.repo, **_settings(args))
        elif args.index_command == "refresh":
            report = refresh(
                args.repo, **_settings(args), base_commit=args.base_commit,
                base_tree=args.base_tree, no_cache=args.no_cache,
            ).report
        else:
            report = index(
                args.repo, **_settings(args), rebuild=args.rebuild, no_cache=args.no_cache,
            ).report
    except (IndexError, privacy.PrivacyError) as exc:
        print(json.dumps({"status": "refused", "reason": str(exc)}, sort_keys=True))
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


def add_cli(commands):
    """Register private index commands under the existing knowledge subparsers."""
    build = commands.add_parser("index", help="Build a private index of authorized pinned paths")
    _source_arguments(build)
    mode = build.add_mutually_exclusive_group()
    mode.add_argument("--no-cache", action="store_true")
    mode.add_argument("--rebuild", action="store_true")
    build.set_defaults(handler=_run_cli, index_command="index")

    status = commands.add_parser("inspect", help="Report cache status without writing")
    _source_arguments(status)
    status.set_defaults(handler=_run_cli, index_command="inspect")

    update = commands.add_parser("refresh", help="Refresh against a different pinned tree")
    _source_arguments(update)
    update.add_argument("--base-commit", required=True)
    update.add_argument("--base-tree", required=True)
    update.add_argument("--no-cache", action="store_true")
    update.set_defaults(handler=_run_cli, index_command="refresh")

    cleanup = commands.add_parser("prune", help="Preview eligible private index cleanup")
    _root_arguments(cleanup)
    cleanup.add_argument("--apply", action="store_true")
    cleanup.add_argument("--all", dest="remove_all", action="store_true")
    cleanup.set_defaults(handler=_run_cli, index_command="prune")
