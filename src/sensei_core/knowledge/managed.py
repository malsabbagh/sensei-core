"""Managed local index build, refresh, and revocation within an approved scope (EN-04).

Builds on pinned Git extraction (`knowledge._extract`), verified grants (`knowledge.index`),
and private atomic storage (`knowledge._index_store`), adding role & selection partitioning,
explicit refresh authorization, revocation, preview isolation, tighter caller retention bounds,
and typed outcomes (`cold`, `warm`, `incremental`, `no_cache`, `revoked`, `stale`, `partial`,
`unsupported`).
"""

from __future__ import annotations

import errno
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from time import monotonic, time
from typing import Any

from .. import privacy
from . import _index_store as store
from ._extract import _GRAMMAR, _MAX, _git, _listed, _normalize_documents, _path, _pin, _sizes
from ._index_impact import Impact, compare
from ._records import (
    EXTRACTOR_VERSION,
    RESOLUTION_VERSION,
    Graph,
    Limits,
    digest,
)
from .index import (
    _SCHEMA,
    Grant,
    _build,
    _persist,
    _records,
    _screen,
    _Syntax,
)
from .index import IndexError as KnowledgeIndexError

MANAGED_SCHEMA_VERSION = 1
PROJECTION_VERSION = 1
MANAGED_OUTCOMES = (
    "cold",
    "warm",
    "incremental",
    "no_cache",
    "revoked",
    "stale",
    "partial",
    "unsupported",
)

_DEFAULT_LIMITS = Limits()
_LABEL = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_DIGEST = re.compile(r"^[a-f0-9]{64}$")

_CACHE_MISS_OUTCOMES: dict[str, tuple[str, str]] = {
    "cache_busy": ("stale", "cache_busy"),
    "cache_expired": ("stale", "cache_expired"),
    "cache_capacity": ("stale", "cache_capacity"),
    "cache_corrupt": ("stale", "cache_corrupt"),
    "cache_schema_changed": ("stale", "cache_schema_changed"),
    "cache_absent": ("stale", "cache_absent"),
    "cache_unsupported": ("unsupported", "cache_unsupported"),
    "cache_unavailable": ("unsupported", "cache_unavailable"),
    "cache_readonly": ("unsupported", "cache_readonly"),
    "incomplete_source": ("partial", "incomplete_source"),
    "source_changed": ("stale", "source_changed"),
    "unsafe_cache": ("revoked", "unsafe_cache"),
    "workspace_cache_opt_in_required": ("unsupported", "workspace_cache_opt_in_required"),
}


@dataclass(frozen=True)
class ManagedScope:
    """Explicitly pinned, host-authorized scope for a managed local index operation."""

    repository: str | Path
    commit: str
    tree: str
    grant: Grant
    role: str
    selection_digest: str | None = None
    module_roots: tuple[str, ...] = (".", "src")
    documents: tuple = ()
    limits: Limits = _DEFAULT_LIMITS
    policy: dict[str, Any] | None = None
    revoked: bool = False
    expected_extractor_version: int = EXTRACTOR_VERSION
    expected_resolution_version: int = RESOLUTION_VERSION
    expected_projection_version: int = PROJECTION_VERSION
    expected_schema_version: int = MANAGED_SCHEMA_VERSION


@dataclass(frozen=True)
class ManagedOptions:
    """Explicit caller controls for cache reuse, refresh authority, and bounds."""

    cache_parent: str | Path | None = None
    workspace_root: str | Path | None = None
    no_cache: bool = False
    allow_refresh: bool = False
    base_commit: str | None = None
    base_tree: str | None = None
    preview: bool = False
    require_complete: bool = False
    max_bytes: int = store._MAX_BYTES
    max_age_seconds: int = store._LIFETIME
    rebuild: bool = False
    fail_on_busy: bool = False


@dataclass(frozen=True)
class ManagedResult:
    """Structured outcome of a managed index operation."""

    status: str  # "ok" | "hold" | "refused"
    outcome: str  # one of MANAGED_OUTCOMES
    reason_code: str
    cache_decision: str
    graph: Graph | None
    graph_digest: str | None
    facts_digest: str | None
    impact: Impact | None
    partition_key: str | None
    report: dict[str, Any]
    effects_occurred: bool = False


@dataclass(frozen=True)
class _VerifiedManagedRequest:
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
    role: str
    selection_digest: str
    grant_digest: str


def _facts_digest(graph: Graph) -> str:
    summary = [
        {
            "path": file.path,
            "status": file.status,
            "blob": file.blob,
            "facts": [
                {"id": f.id, "kind": f.kind, "name": f.name, "line": f.span.line}
                for f in file.facts
            ],
        }
        for file in graph.files
    ]
    return digest(summary)


def _grant_digest(grant: Grant) -> str:
    return digest({
        "trust_domain": grant.trust_domain,
        "repository_id": grant.repository_id,
        "policy_digest": grant.policy_digest,
        "paths": sorted(set(grant.paths)),
    })


def _validate_and_pin(scope: ManagedScope) -> tuple[_VerifiedManagedRequest | None, str | None, str | None]:
    """Validate version pins, revocation, grant, role, selection, and Git tree before any read."""
    if type(scope) is not ManagedScope:
        raise KnowledgeIndexError("invalid_scope")
    # 1. Check format & extractor/resolution/projection version pins first.
    if (
        scope.expected_schema_version != MANAGED_SCHEMA_VERSION
        or scope.expected_extractor_version != EXTRACTOR_VERSION
        or scope.expected_resolution_version != RESOLUTION_VERSION
        or scope.expected_projection_version != PROJECTION_VERSION
    ):
        return None, "unsupported", "unsupported_version"
    # 2. Check role & grant structure before touching source or cache.
    if type(scope.role) is not str or not _LABEL.fullmatch(scope.role):
        raise KnowledgeIndexError("invalid_role")
    grant = scope.grant
    if (
        type(grant) is not Grant
        or not all(
            type(value) is str and _LABEL.fullmatch(value)
            for value in (grant.trust_domain, grant.repository_id)
        )
        or type(grant.policy_digest) is not str
        or not _DIGEST.fullmatch(grant.policy_digest)
        or type(grant.paths) is not tuple
        or not grant.paths
        or type(scope.limits) is not Limits
        or any(
            type(value) is not int or not 0 < value <= getattr(_MAX, key)
            for key, value in vars(scope.limits).items()
        )
        or len(grant.paths) > scope.limits.max_files
        or not all(map(_path, grant.paths))
    ):
        raise KnowledgeIndexError("invalid_grant")
    if type(scope.revoked) is not bool:
        raise KnowledgeIndexError("invalid_grant")
    # 3. Deny revoked access immediately before touching repository content or cache.
    if scope.revoked:
        return None, "revoked", "revoked_grant"

    if not _pin(scope.commit) or not _pin(scope.tree) or len(scope.commit) != len(scope.tree):
        raise KnowledgeIndexError("invalid_pin")
    if (
        type(scope.module_roots) is not tuple
        or len(scope.module_roots) > 16
        or not all(_path(root) or root == "." for root in scope.module_roots)
    ):
        raise KnowledgeIndexError("invalid_module_roots")
    paths = tuple(sorted(set(grant.paths)))
    roots = tuple(sorted(set(scope.module_roots), key=lambda r: (-len(r), r)))
    documents, invalid = _normalize_documents(scope.documents, set(paths), scope.limits)
    if invalid:
        raise KnowledgeIndexError("invalid_document_grant")
    if scope.selection_digest is not None:
        if type(scope.selection_digest) is not str or not _DIGEST.fullmatch(scope.selection_digest):
            raise KnowledgeIndexError("invalid_selection")
        sel_digest = scope.selection_digest
    else:
        sel_digest = digest({
            "role": scope.role,
            "module_roots": roots,
            "paths": paths,
            "documents": tuple(asdict(doc) for doc in documents),
        })
    if scope.policy is not None:
        privacy.validate_policy(scope.policy)
    try:
        root = Path(scope.repository).resolve(strict=True)
        if not ((root / ".git").exists() or (root / "objects").is_dir()):
            raise KnowledgeIndexError("invalid_repository")
        deadline = monotonic() + 30
        common = Path(
            _git(
                root, deadline, "rev-parse", "--path-format=absolute", "--git-common-dir",
            ).decode().rstrip("\n")
        ).resolve(strict=True)
        info = common.stat()
        entries = _listed(root, deadline, scope.commit, scope.tree, paths)
        sizes = _sizes(root, deadline, entries)
    except KnowledgeIndexError:
        raise
    except (OSError, RuntimeError, ValueError):
        raise KnowledgeIndexError("unverified_pin") from None

    partition_key = digest((
        "managed.v1",
        str(common),
        info.st_dev,
        info.st_ino,
        grant.trust_domain,
        grant.repository_id,
        grant.policy_digest,
        scope.role,
        sel_digest,
        paths,
        roots,
        tuple(asdict(doc) for doc in documents),
        asdict(scope.limits),
        EXTRACTOR_VERSION,
        RESOLUTION_VERSION,
        PROJECTION_VERSION,
        _GRAMMAR,
        sys.version_info[:3],
        scope.policy,
    ))
    req = _VerifiedManagedRequest(
        repository=root,
        commit=scope.commit,
        tree=scope.tree,
        paths=paths,
        limits=scope.limits,
        module_roots=roots,
        documents=documents,
        identity=partition_key,
        inventory=entries,
        inventory_digest=digest((entries, sizes)),
        role=scope.role,
        selection_digest=sel_digest,
        grant_digest=_grant_digest(grant),
    )
    return req, None, None


def _hold(
    outcome: str,
    reason_code: str,
    *,
    role: str,
    partition_key: str | None = None,
    cache_decision: str | None = None,
    graph: Graph | None = None,
    impact: Impact | None = None,
    observed_reads: dict[str, int] | None = None,
) -> ManagedResult:
    reads = observed_reads or {
        "cache_reads": 0,
        "cache_writes": 0,
        "files_read": 0,
        "syntax_hits": 0,
        "syntax_misses": 0,
        "reused_facts": 0,
    }
    graph_digest = graph.identity if graph is not None else None
    facts_digest = _facts_digest(graph) if graph is not None else None
    coverage = (
        ("incomplete" if graph.gaps else "complete")
        if graph is not None
        else "unknown"
    )
    report = {
        "schema": "sensei.managed-index/1",
        "status": "hold",
        "outcome": outcome,
        "reason_code": reason_code,
        "cache_decision": cache_decision or outcome,
        "role": role,
        "partition_key": partition_key,
        "coverage": coverage,
        "graph_digest": graph_digest,
        "facts_digest": facts_digest,
        "observed_reads": reads,
        "effects_occurred": False,
    }
    return ManagedResult(
        status="hold",
        outcome=outcome,
        reason_code=reason_code,
        cache_decision=cache_decision or outcome,
        graph=graph,
        graph_digest=graph_digest,
        facts_digest=facts_digest,
        impact=impact,
        partition_key=partition_key,
        report=report,
        effects_occurred=False,
    )


def _ok_result(
    *,
    outcome: str,
    reason_code: str,
    cache_decision: str,
    graph: Graph,
    request: _VerifiedManagedRequest,
    impact: Impact | None,
    bytes_stored: int,
    published_at: int | None,
    observed_reads: dict[str, int],
    effects_occurred: bool,
    require_complete: bool,
) -> ManagedResult:
    coverage = "incomplete" if graph.gaps else "complete"
    if coverage == "incomplete":
        final_outcome = "partial"
        if require_complete:
            return _hold(
                "partial",
                "incomplete_coverage",
                role=request.role,
                partition_key=request.identity,
                cache_decision=cache_decision,
                graph=graph,
                impact=impact,
                observed_reads=observed_reads,
            )
    else:
        final_outcome = outcome

    g_digest = graph.identity
    f_digest = _facts_digest(graph)
    covered = sum(f.status == "covered" for f in graph.files)
    report: dict[str, Any] = {
        "schema": "sensei.managed-index/1",
        "status": "ok",
        "outcome": final_outcome,
        "reason_code": reason_code,
        "cache_decision": cache_decision,
        "role": request.role,
        "partition_key": request.identity,
        "selection_digest": request.selection_digest,
        "grant_digest": request.grant_digest,
        "coverage": coverage,
        "files": len(graph.files),
        "covered": covered,
        "facts": sum(len(f.facts) for f in graph.files),
        "edges": len(graph.edges),
        "gaps": len(graph.gaps),
        "bytes": bytes_stored,
        "published_at": published_at,
        "graph_digest": g_digest,
        "facts_digest": f_digest,
        "observed_reads": observed_reads,
        "effects_occurred": effects_occurred,
    }
    if impact is not None:
        report["impact_status"] = impact.status
        report["changed_paths"] = list(impact.changed_paths)
        report["affected_paths"] = list(impact.affected_paths)
    return ManagedResult(
        status="ok",
        outcome=final_outcome,
        reason_code=reason_code,
        cache_decision=cache_decision,
        graph=graph,
        graph_digest=g_digest,
        facts_digest=f_digest,
        impact=impact,
        partition_key=request.identity,
        report=report,
        effects_occurred=effects_occurred,
    )


def _validate_options(options: ManagedOptions) -> tuple[int, int]:
    if type(options) is not ManagedOptions:
        raise KnowledgeIndexError("invalid_options")
    if options.no_cache and options.rebuild:
        raise KnowledgeIndexError("conflicting_cache_options")
    if (options.base_commit is None) != (options.base_tree is None):
        raise KnowledgeIndexError("invalid_pin")
    if type(options.max_bytes) is not int or not 0 < options.max_bytes <= store._MAX_BYTES:
        raise KnowledgeIndexError("invalid_retention")
    if type(options.max_age_seconds) is not int or not 0 < options.max_age_seconds <= store._LIFETIME:
        raise KnowledgeIndexError("invalid_retention")
    return options.max_bytes, options.max_age_seconds


def resolve_managed_projection(
    scope: ManagedScope,
    options: ManagedOptions = ManagedOptions(),
) -> ManagedResult:
    """Resolve, reuse, refresh, or hold a scoped local projection with zero unauthorized side effects."""
    max_bytes, max_age = _validate_options(options)
    request, early_outcome, early_reason = _validate_and_pin(scope)
    if early_outcome is not None:
        return _hold(early_outcome, early_reason or early_outcome, role=scope.role)
    assert request is not None

    # Validate explicit base pin if incremental refresh was requested.
    base_request: _VerifiedManagedRequest | None = None
    if options.base_commit is not None and options.base_tree is not None:
        if not options.allow_refresh:
            return _hold(
                "stale",
                "refresh_not_authorized",
                role=request.role,
                partition_key=request.identity,
                cache_decision="stale",
            )
        base_scope = ManagedScope(
            repository=scope.repository,
            commit=options.base_commit,
            tree=options.base_tree,
            grant=scope.grant,
            role=scope.role,
            selection_digest=request.selection_digest,
            module_roots=scope.module_roots,
            documents=scope.documents,
            limits=scope.limits,
            policy=scope.policy,
            revoked=False,
        )
        try:
            base_request, _, _ = _validate_and_pin(base_scope)
        except KnowledgeIndexError as exc:
            if str(exc) != "unverified_pin":
                raise
            base_request = None

    # 1. Cold no-cache path: never touches cache directories.
    if options.no_cache:
        syntax = _Syntax({})
        graph = _build(request, syntax)
        counters = syntax.counters()
        impact = None
        if base_request is not None:
            base_graph = _build(base_request, _Syntax({}))
            impact = compare(base_request, base_graph, request, graph)
        reads = {
            "cache_reads": 0,
            "cache_writes": 0,
            "files_read": len(graph.files),
            **counters,
        }
        return _ok_result(
            outcome="no_cache",
            reason_code="no_cache",
            cache_decision="no_cache",
            graph=graph,
            request=request,
            impact=impact,
            bytes_stored=0,
            published_at=None,
            observed_reads=reads,
            effects_occurred=False,
            require_complete=options.require_complete,
        )

    # 2. Preview mode: read-only cache check, ephemeral in-memory compute if missing, ZERO durable writes!
    if options.preview:
        try:
            root = store.cache_parent(options.cache_parent, options.workspace_root)
            with store.partition(root, request.identity, write=False, run_root=options.workspace_root) as fd:
                _, graph, size, published = _records(fd, request)
                if graph is not None and (time() - published) < max_age and size <= max_bytes:
                    count = sum(len(f.facts) for f in graph.files)
                    reads = {
                        "cache_reads": 1,
                        "cache_writes": 0,
                        "files_read": 0,
                        "syntax_hits": 0,
                        "syntax_misses": 0,
                        "reused_facts": count,
                    }
                    return _ok_result(
                        outcome="warm",
                        reason_code="preview_warm",
                        cache_decision="warm",
                        graph=graph,
                        request=request,
                        impact=None,
                        bytes_stored=size,
                        published_at=published,
                        observed_reads=reads,
                        effects_occurred=False,
                        require_complete=options.require_complete,
                    )
        except (store.CacheMiss, FileNotFoundError):
            pass

        syntax = _Syntax({})
        graph = _build(request, syntax)
        reads = {
            "cache_reads": 0,
            "cache_writes": 0,
            "files_read": len(graph.files),
            **syntax.counters(),
        }
        return _ok_result(
            outcome="no_cache",
            reason_code="preview_ephemeral",
            cache_decision="no_cache",
            graph=graph,
            request=request,
            impact=None,
            bytes_stored=0,
            published_at=None,
            observed_reads=reads,
            effects_occurred=False,
            require_complete=options.require_complete,
        )

    # 3. Managed persistent path: verify cache parent, lock partition, check warm/stale/incremental/cold.
    try:
        root = store.cache_parent(options.cache_parent, options.workspace_root)
        with store.partition(root, request.identity, write=True, run_root=options.workspace_root) as fd:
            records: dict[str, Any] = {"snapshots": [], "syntax": {}}
            graph: Graph | None = None
            base_graph: Graph | None = None
            size = 0
            published: int | None = None
            miss_reason = "rebuild" if options.rebuild else "cache_absent"

            if not options.rebuild:
                try:
                    records, graph, size, published = _records(fd, request)
                except store.CacheMiss as exc:
                    miss_reason = str(exc)
                    if miss_reason == "cache_expired" and not options.allow_refresh and not options.rebuild:
                        return _hold(
                            "stale",
                            "cache_expired",
                            role=request.role,
                            partition_key=request.identity,
                            cache_decision="stale",
                        )
                    records = {"snapshots": [], "syntax": {}}
                else:
                    if published is not None and (time() - published) >= max_age:
                        if not options.allow_refresh and not options.rebuild:
                            return _hold(
                                "stale",
                                "cache_expired",
                                role=request.role,
                                partition_key=request.identity,
                                cache_decision="stale",
                            )
                        graph = None
                        miss_reason = "cache_expired"
                    elif size > max_bytes:
                        if not options.allow_refresh and not options.rebuild:
                            return _hold(
                                "stale",
                                "cache_capacity",
                                role=request.role,
                                partition_key=request.identity,
                                cache_decision="stale",
                            )
                        graph = None
                        miss_reason = "cache_capacity"

            # Warm hit for exact pinned tree!
            if graph is not None and base_request is None:
                count = sum(len(f.facts) for f in graph.files)
                reads = {
                    "cache_reads": 1,
                    "cache_writes": 0,
                    "files_read": 0,
                    "syntax_hits": 0,
                    "syntax_misses": 0,
                    "reused_facts": count,
                }
                return _ok_result(
                    outcome="warm",
                    reason_code="tree_hit",
                    cache_decision="warm",
                    graph=graph,
                    request=request,
                    impact=None,
                    bytes_stored=size,
                    published_at=published,
                    observed_reads=reads,
                    effects_occurred=False,
                    require_complete=options.require_complete,
                )

            # Check if partition already has older tree(s) and caller did NOT authorize refresh.
            has_prior_snapshots = bool(records["snapshots"])
            if has_prior_snapshots and graph is None and not options.allow_refresh and not options.rebuild:
                return _hold(
                    "stale",
                    "refresh_not_authorized",
                    role=request.role,
                    partition_key=request.identity,
                    cache_decision="stale",
                )

            # Build target graph, reusing syntax cache on authorized incremental refresh.
            syntax = _Syntax(records["syntax"] if (has_prior_snapshots and not options.rebuild) else {})
            if base_request is not None:
                _, base_graph, _, _ = (
                    (records, None, 0, None)
                    if not has_prior_snapshots
                    else _try_read_base(fd, base_request)
                )
                if base_graph is None:
                    base_graph = _build(base_request, syntax)

            if graph is None:
                graph = _build(request, syntax)

            counters = syntax.counters()
            impact = (
                compare(base_request, base_graph, request, graph)
                if base_request is not None
                else None
            )

            try:
                # Screen privacy AND verify caller's tighter `max_bytes` bound strictly BEFORE
                # calling `_persist` / opening or mutating any file on disk (RS-7C5A39, RS-189A28).
                candidate_body = graph.to_dict()
                del candidate_body["identity"], candidate_body["snapshot"]["commit"]
                used_keys = sorted((syntax.reads.keys() | syntax.writes.keys()) & syntax.keys())
                current_entry = {
                    "commit": request.commit,
                    "tree": request.tree,
                    "inventory": request.inventory_digest,
                    "uses": used_keys,
                    "graph": candidate_body,
                }
                candidate_records = {
                    "snapshots": [current_entry],
                    "syntax": {key: syntax[key] for key in used_keys},
                }
                _screen(candidate_records, scope.policy)
                # Compute exact serialized entry size (64-byte hex digest + newline + canonical JSON).
                older_for_persist = [
                    item for item in records["snapshots"] if item["tree"] != request.tree
                ]
                while True:
                    snap_list = [current_entry, *older_for_persist]
                    key_set = sorted(set().union(*(item["uses"] for item in snap_list)))
                    packet = {
                        "schema": _SCHEMA,
                        "partition": request.identity,
                        "records": {
                            "snapshots": snap_list,
                            "syntax": {key: syntax[key] for key in key_set},
                        },
                    }
                    estimated_size = 65 + len(store._canonical(packet))
                    if estimated_size <= max_bytes:
                        break
                    if not older_for_persist:
                        return _hold(
                            "stale",
                            "cache_capacity",
                            role=request.role,
                            partition_key=request.identity,
                            cache_decision="stale",
                            observed_reads={
                                "cache_reads": int(has_prior_snapshots),
                                "cache_writes": 0,
                                "files_read": len(graph.files),
                                **counters,
                            },
                        )
                    older_for_persist.pop()
                stored_size = _persist(fd, request, graph, syntax, older_for_persist, scope.policy)
            except privacy.PrivacyError:
                return _hold(
                    "revoked",
                    "privacy_refused",
                    role=request.role,
                    partition_key=request.identity,
                    cache_decision="refused",
                    observed_reads={
                        "cache_reads": int(has_prior_snapshots),
                        "cache_writes": 0,
                        "files_read": len(graph.files),
                        **counters,
                    },
                )
            _, _, new_published = store.read(fd, schema=_SCHEMA, key=request.identity)
            recovered_stale = miss_reason in ("cache_expired", "cache_capacity")
            is_incremental = bool(
                options.allow_refresh
                and (has_prior_snapshots or base_request is not None or recovered_stale)
            )
            outcome = "incremental" if is_incremental else "cold"
            reason = "incremental_refresh" if is_incremental else (
                "rebuild" if options.rebuild else "cold_build"
            )
            reads = {
                "cache_reads": int(has_prior_snapshots),
                "cache_writes": 1,
                "files_read": len(graph.files),
                **counters,
            }
            return _ok_result(
                outcome=outcome,
                reason_code=reason,
                cache_decision=outcome,
                graph=graph,
                request=request,
                impact=impact,
                bytes_stored=stored_size,
                published_at=new_published,
                observed_reads=reads,
                effects_occurred=True,
                require_complete=options.require_complete,
            )
    except store.CacheMiss as exc:
        reason = str(exc)
        if reason in ("cache_busy", "cache_unavailable") and not options.fail_on_busy:
            # Safe fallback to in-memory graph ONLY for explicitly transient lock/storage misses.
            syntax = _Syntax({})
            graph = _build(request, syntax)
            reads = {
                "cache_reads": 0,
                "cache_writes": 0,
                "files_read": len(graph.files),
                **syntax.counters(),
            }
            return _ok_result(
                outcome="no_cache",
                reason_code=reason,
                cache_decision="no_cache",
                graph=graph,
                request=request,
                impact=None,
                bytes_stored=0,
                published_at=None,
                observed_reads=reads,
                effects_occurred=False,
                require_complete=options.require_complete,
            )
        # Fail closed with explicit typed outcomes for all non-transient or fail_on_busy misses.
        if reason in _CACHE_MISS_OUTCOMES:
            hold_outcome, hold_reason = _CACHE_MISS_OUTCOMES[reason]
        else:
            hold_outcome = "unsupported"
            hold_reason = reason if _LABEL.fullmatch(reason) else "unknown_cache_error"
        return _hold(hold_outcome, hold_reason, role=request.role, partition_key=request.identity)


def _try_read_base(fd, base_request: _VerifiedManagedRequest):
    try:
        return _records(fd, base_request)
    except store.CacheMiss:
        return {"snapshots": [], "syntax": {}}, None, 0, None


def revoke_managed_scope(
    scope: ManagedScope,
    *,
    cache_parent: str | Path | None = None,
    workspace_root: str | Path | None = None,
) -> dict[str, Any]:
    """Revoke and purge only the disposable cache partition for this scope.

    Never touches workspaces, immutable receipts, or private product journals.
    """
    unrevoked = ManagedScope(
        repository=scope.repository,
        commit=scope.commit,
        tree=scope.tree,
        grant=scope.grant,
        role=scope.role,
        selection_digest=scope.selection_digest,
        module_roots=scope.module_roots,
        documents=scope.documents,
        limits=scope.limits,
        policy=scope.policy,
        revoked=False,
        expected_extractor_version=scope.expected_extractor_version,
        expected_resolution_version=scope.expected_resolution_version,
        expected_projection_version=scope.expected_projection_version,
        expected_schema_version=scope.expected_schema_version,
    )
    request, early_outcome, early_reason = _validate_and_pin(unrevoked)
    if early_outcome is not None or request is None:
        return {
            "status": "hold",
            "outcome": early_outcome or "unsupported",
            "reason_code": early_reason or "unsupported_version",
            "partition_key": None,
            "removed_entries": 0,
            "removed_bytes": 0,
            "receipts_preserved": True,
        }
    removed_entries = 0
    removed_bytes = 0
    try:
        root = store.cache_parent(cache_parent, workspace_root)
        with store.root_fd(root, create=False, run_root=workspace_root) as fd:
            store._lock(fd, exclusive=True)
            try:
                with store._dir(fd, request.identity, private=True) as part:
                    for filename in (store._ENTRY, store._PENDING):
                        info = store._entry_info(part, filename)
                        if info is not None:
                            removed_bytes += info.st_size
                            removed_entries += 1
                            os.unlink(filename, dir_fd=part)
                try:
                    os.rmdir(request.identity, dir_fd=fd)
                except OSError as exc:
                    if exc.errno not in (errno.ENOENT, errno.ENOTEMPTY):
                        return {
                            "status": "hold",
                            "outcome": "unsupported",
                            "reason_code": "cache_unavailable",
                            "partition_key": request.identity,
                            "removed_entries": removed_entries,
                            "removed_bytes": removed_bytes,
                            "receipts_preserved": True,
                        }
            except FileNotFoundError:
                pass
    except store.CacheMiss as exc:
        if str(exc) != "cache_absent":
            return {
                "status": "hold",
                "outcome": "unsupported",
                "reason_code": str(exc),
                "partition_key": request.identity,
                "removed_entries": 0,
                "removed_bytes": 0,
                "receipts_preserved": True,
            }
    return {
        "status": "revoked",
        "outcome": "revoked",
        "reason_code": "revoked_grant",
        "partition_key": request.identity,
        "removed_entries": removed_entries,
        "removed_bytes": removed_bytes,
        "receipts_preserved": True,
    }


def evict_managed_cache(
    *,
    cache_parent: str | Path | None = None,
    workspace_root: str | Path | None = None,
    remove_all: bool = False,
    apply: bool = True,
) -> dict[str, Any]:
    """Evict disposable local index cache entries without touching receipts or journals."""
    try:
        root = store.cache_parent(cache_parent, workspace_root)
    except store.CacheMiss as exc:
        return {"status": str(exc), "entries": 0, "bytes": 0, "receipts_preserved": True}
    report = store.prune(root, apply=apply, remove_all=remove_all, run_root=workspace_root)
    return {**report, "receipts_preserved": True}


class ManagedIndex:
    """Reusable consumer-facing facade for authorized local index operations."""

    def __init__(
        self,
        *,
        cache_parent: str | Path | None = None,
        workspace_root: str | Path | None = None,
        max_bytes: int = store._MAX_BYTES,
        max_age_seconds: int = store._LIFETIME,
    ):
        self.cache_parent = cache_parent
        self.workspace_root = workspace_root
        self.max_bytes = max_bytes
        self.max_age_seconds = max_age_seconds

    def resolve(
        self,
        scope: ManagedScope,
        *,
        no_cache: bool = False,
        allow_refresh: bool = False,
        base_commit: str | None = None,
        base_tree: str | None = None,
        preview: bool = False,
        require_complete: bool = False,
        rebuild: bool = False,
        fail_on_busy: bool = False,
    ) -> ManagedResult:
        options = ManagedOptions(
            cache_parent=self.cache_parent,
            workspace_root=self.workspace_root,
            no_cache=no_cache,
            allow_refresh=allow_refresh,
            base_commit=base_commit,
            base_tree=base_tree,
            preview=preview,
            require_complete=require_complete,
            max_bytes=self.max_bytes,
            max_age_seconds=self.max_age_seconds,
            rebuild=rebuild,
            fail_on_busy=fail_on_busy,
        )
        return resolve_managed_projection(scope, options)

    def revoke(self, scope: ManagedScope) -> dict[str, Any]:
        return revoke_managed_scope(
            scope,
            cache_parent=self.cache_parent,
            workspace_root=self.workspace_root,
        )

    def evict(self, *, remove_all: bool = False, apply: bool = True) -> dict[str, Any]:
        return evict_managed_cache(
            cache_parent=self.cache_parent,
            workspace_root=self.workspace_root,
            remove_all=remove_all,
            apply=apply,
        )


def _run_managed_cli(args) -> int:
    try:
        if args.managed_command == "evict":
            report = evict_managed_cache(
                cache_parent=args.cache_parent,
                workspace_root=args.workspace_root,
                remove_all=args.remove_all,
                apply=args.apply,
            )
            print(json.dumps(report, sort_keys=True))
            return 0 if report["status"] in ("pruned", "preview", "cache_absent") else 1

        grant = Grant(
            args.trust_domain,
            args.repository_id,
            args.policy_digest,
            tuple(args.allow),
        )
        scope = ManagedScope(
            repository=args.repo,
            commit=args.commit,
            tree=args.tree,
            grant=grant,
            role=args.role,
            selection_digest=args.selection_digest,
            revoked=getattr(args, "revoked", False),
        )
        if args.managed_command == "revoke":
            report = revoke_managed_scope(
                scope,
                cache_parent=args.cache_parent,
                workspace_root=args.workspace_root,
            )
            print(json.dumps(report, sort_keys=True))
            return 0 if report["status"] == "revoked" else 1

        options = ManagedOptions(
            cache_parent=args.cache_parent,
            workspace_root=args.workspace_root,
            no_cache=args.no_cache,
            allow_refresh=args.allow_refresh,
            base_commit=args.base_commit,
            base_tree=args.base_tree,
            preview=args.preview,
            require_complete=args.require_complete,
            rebuild=args.rebuild,
        )
        result = resolve_managed_projection(scope, options)
        print(json.dumps(result.report, sort_keys=True))
        return 0 if result.status == "ok" else 1
    except (KnowledgeIndexError, privacy.PrivacyError) as exc:
        print(json.dumps({"status": "refused", "reason_code": str(exc)}, sort_keys=True))
        return 1
    except (TypeError, ValueError, OSError):
        print(json.dumps({"status": "refused", "reason_code": "invalid_scope"}, sort_keys=True))
        return 1


def add_managed_cli(operations) -> None:
    """Register `sensei-core knowledge managed {resolve,revoke,evict}` subcommands."""
    managed = operations.add_parser(
        "managed", help="Manage scoped local index build, refresh, and revocation"
    )
    sub = managed.add_subparsers(required=True)

    def add_scope_args(parser):
        for name in ("repo", "commit", "tree", "trust-domain", "repository-id", "policy-digest", "role"):
            parser.add_argument(f"--{name}", required=True)
        parser.add_argument("--allow", action="append", required=True, help="Authorized exact path")
        parser.add_argument("--selection-digest", default=None)
        parser.add_argument("--cache-parent", default=None)
        parser.add_argument("--workspace-root", default=None)

    res = sub.add_parser("resolve", help="Build, reuse, refresh, or hold a scoped projection")
    add_scope_args(res)
    res.add_argument("--no-cache", action="store_true")
    res.add_argument("--rebuild", action="store_true")
    res.add_argument("--preview", action="store_true")
    res.add_argument("--allow-refresh", action="store_true")
    res.add_argument("--base-commit", default=None)
    res.add_argument("--base-tree", default=None)
    res.add_argument("--require-complete", action="store_true")
    res.add_argument("--revoked", action="store_true")
    res.set_defaults(handler=_run_managed_cli, managed_command="resolve")

    rev = sub.add_parser("revoke", help="Revoke and purge cache for a scope without touching receipts")
    add_scope_args(rev)
    rev.set_defaults(handler=_run_managed_cli, managed_command="revoke")

    evict = sub.add_parser("evict", help="Evict disposable managed cache entries only")
    evict.add_argument("--cache-parent", default=None)
    evict.add_argument("--workspace-root", default=None)
    evict.add_argument("--apply", action="store_true")
    evict.add_argument("--all", dest="remove_all", action="store_true")
    evict.set_defaults(handler=_run_managed_cli, managed_command="evict")
