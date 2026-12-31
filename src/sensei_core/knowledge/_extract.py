"""Authorize tree paths before reading objects, then resolve in one collection."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from collections import defaultdict
from collections.abc import Iterable, MutableMapping
from dataclasses import asdict, replace
from hashlib import sha256
from itertools import islice
from pathlib import Path
from time import monotonic

from ._python import ParseGap, Resolver, collect, dump_syntax, load_syntax, make_fact
from ._records import (
    EXTRACTOR_VERSION,
    RESOLUTION_VERSION,
    DocumentLink,
    Edge,
    File,
    Gap,
    Graph,
    Limits,
    Snapshot,
    Span,
    digest,
)

_OID = re.compile(r"[a-f0-9]{40}(?:[a-f0-9]{24})?")
_DOC_LINK = re.compile(r"\]\(([^\s()#]+)(?:#[^\s()]*)?\)")
_DOCUMENT_KINDS = {"policy", "adr", "instructions", "contract", "interface"}
_REGULAR = {"100644", "100755"}
_FIRST_LINE = Span(1, 0, 1, 0)
_DEFAULT_LIMITS = Limits()
_MAX = Limits(1024, 512 * 1024, 8 * 1024 * 1024, 20_000, 80, 48_000, 48_000)
_GRAMMAR = f"{sys.implementation.name}-{sys.version_info.major}.{sys.version_info.minor}"


class _GitGap(ValueError):
    """Fixed Git failure code with no stderr or repository path."""


def _git(repository, deadline, *args, stdin=None):
    try:
        return subprocess.run(
            ["git", "--no-replace-objects", "--literal-pathspecs", "-c", "protocol.allow=never", *args],
            cwd=repository,
            env={
                "PATH": os.environ.get("PATH", os.defpath),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_GRAFT_FILE": os.devnull,
                "GIT_NO_LAZY_FETCH": "1",
                "GIT_OPTIONAL_LOCKS": "0",
                "GIT_TERMINAL_PROMPT": "0",
                "LC_ALL": "C",
            },
            input=b"" if stdin is None else stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=max(0.01, deadline - monotonic()),
            check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError, ValueError):
        raise _GitGap("git_unavailable") from None


def _path(value):
    if type(value) is not str or len(value) > 512 or "\\" in value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    parts = value.split("/")
    return len(parts) <= 32 and all(
        part not in {"", ".", ".."} and not any(ord(c) < 32 or ord(c) == 127 for c in part)
        for part in parts
    )


def _pin(value):
    return value if type(value) is str and _OID.fullmatch(value) else ""


def _listed(root, deadline, commit, tree, scope):
    # Keep branch names, symbolic refs, replacement objects, and the working tree
    # out of the source selection. Reject incorrect commit/tree pairs before reads.
    if _git(root, deadline, "rev-parse", "--show-prefix").strip():
        raise _GitGap("git_unavailable")
    if _git(root, deadline, "cat-file", "-t", commit) != b"commit\n":
        raise _GitGap("invalid_pin")
    if int(_git(root, deadline, "cat-file", "-s", commit)) > 1024 * 1024:
        raise _GitGap("invalid_pin")
    actual = _git(root, deadline, "rev-parse", "--verify", f"{commit}^{{tree}}")
    if actual.strip() != tree.encode():
        raise _GitGap("invalid_pin")
    output = _git(root, deadline, "ls-tree", "-z", "--full-tree", tree, "--", *scope)
    allowed = set(scope)
    entries = {}
    for record in output.split(b"\0")[:-1]:
        meta, path = record.split(b"\t", 1)
        try:
            name = path.decode("utf-8")
        except UnicodeError:
            continue
        if name in allowed:
            mode, kind, oid = meta.decode("ascii").split()
            if not _pin(oid) or name in entries:
                raise _GitGap("invalid_tree")
            entries[name] = mode, kind, oid
    return entries


def _sizes(root, deadline, entries):
    oids = sorted({oid for mode, kind, oid in entries.values() if mode in _REGULAR and kind == "blob"})
    if not oids:
        return {}
    data = _git(
        root, deadline, "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
        stdin=("\n".join(oids) + "\n").encode(),
    )
    sizes = {}
    allowed = set(oids)
    for line in data.decode("ascii").splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] in allowed and parts[1] == "blob" and parts[2].isdecimal():
            sizes[parts[0]] = int(parts[2])
    return sizes


def _module(path, roots):
    stem = path.rsplit(".", 1)[0]
    for root in roots:
        if root == "." or stem.startswith(root + "/"):
            parts = (stem if root == "." else stem[len(root) + 1:]).split("/")
            if parts[-1] == "__init__":
                parts.pop()
            if parts and all(part.isidentifier() for part in parts):
                return ".".join(parts)
            return None
    return None


def _kind(path):
    name = path.rsplit("/", 1)[-1]
    if name == "AGENTS.md":
        return "instructions"
    if name.endswith(".pyi"):
        return "interface"
    if name.endswith(".py"):
        if name.startswith("test_") or name.endswith("_test.py") or "tests" in path.split("/")[:-1]:
            return "test"
        return "python"
    if name.endswith((".md", ".rst", ".txt")):
        if "policy" in name.lower():
            return "policy"
        if name.lower().startswith("adr-") or set(path.split("/")[:-1]) & {"adr", "adrs"}:
            return "adr"
        return "document"
    return "unsupported"


def _decode(data):
    if b"\0" in data:
        raise ParseGap("binary")
    try:
        return data.decode("utf-8-sig")
    except UnicodeError:
        raise ParseGap("invalid_utf8") from None


def _document_facts(file, text, limits):
    facts = [make_fact(file.blob, "document", "", _FIRST_LINE)]
    references = []
    if file.path.endswith(".md"):
        for line, value in enumerate(text.splitlines(), 1):
            offset = previous = 0
            for match in _DOC_LINK.finditer(value):
                link = match[1]
                if _path(link) and ":" not in link:
                    target = "/".join(filter(None, (file.path.rpartition("/")[0], link)))
                    start, end = match.span(1)
                    column = offset + len(value[previous:start].encode())
                    offset = column + len(link.encode())
                    previous = end
                    span = Span(line, column, line, offset)
                    references.append((target, span))
                    if len(references) > limits.max_ast_nodes:
                        raise ParseGap("parse_limit")
    return tuple(facts), references


def _extract_files(root, deadline, entries, sizes, snapshot, syntax_cache):
    limits = snapshot.limits
    files, syntax, docs, gaps = {}, {}, {}, set()
    total = facts_seen = 0
    for path, (mode, object_kind, blob) in sorted(entries.items()):
        file_id = digest((path, blob))
        kind = _kind(path)
        python = kind in {"python", "test", "interface"}
        module = _module(path, snapshot.module_roots) if python else None
        size = sizes.get(blob)
        file = File(file_id, path, blob, kind, "incomplete", module, size, None)
        code = ""
        if mode not in _REGULAR or object_kind != "blob":
            code = {"120000": "symlink", "160000": "submodule"}.get(mode, "unsupported_type")
        elif kind == "unsupported":
            code = "unsupported_language"
        elif size is None:
            code = "blob_unavailable"
        elif size > limits.max_blob_bytes or size + total > limits.max_total_bytes:
            code = "byte_limit"
        elif facts_seen >= limits.max_facts:
            code = "fact_limit"
        else:
            total += size
            try:
                data = _git(root, deadline, "cat-file", "blob", blob)
                if len(data) != size:
                    raise ParseGap("blob_unavailable")
                file = replace(file, evidence_digest=sha256(data).hexdigest())
                if python and module is None:
                    raise ParseGap("unmapped_module")
                key = digest((blob, _GRAMMAR, EXTRACTOR_VERSION, kind == "test",
                              limits.max_ast_nodes, limits.max_ast_depth))
                if python:
                    parsed = None
                    if syntax_cache is not None:
                        cached = syntax_cache.get(key)
                        if cached is not None:
                            parsed = load_syntax(cached, blob, limits)
                    if parsed is None:
                        parsed = collect(_decode(data), blob, kind == "test", limits)
                        if syntax_cache is not None:
                            syntax_cache[key] = dump_syntax(parsed)
                    facts = parsed.facts
                else:
                    facts, references = _document_facts(file, _decode(data), limits)
                if facts_seen + len(facts) > limits.max_facts:
                    raise ParseGap("fact_limit")
                facts_seen += len(facts)
                file = replace(file, status="covered", facts=facts)
                if python:
                    syntax[path] = parsed
                else:
                    docs[path] = references
            except _GitGap:
                code = "blob_unavailable"
            except ParseGap as exc:
                code = str(exc)
        if code:
            if code in {"binary", "unsupported_type", "unsupported_language", "symlink", "submodule"}:
                file = replace(file, status="unsupported")
            gaps.add(Gap(code, file_id))
        files[path] = file
    return files, syntax, docs, gaps


def _edges(files, syntax, docs, documents, gaps, maximum):
    edges = set()
    modules = defaultdict(list)
    for file in files.values():
        if file.module and file.kind != "interface":
            modules[file.module].append(file.path)
    resolver = Resolver(modules, syntax)

    def add(edge):
        if len(edges) >= maximum:
            gaps.add(Gap("graph_limit"))
            return False
        edges.add(edge)
        return True

    for path, parsed in syntax.items():
        file = files[path]
        for reference in parsed.references:
            target, target_fact, code = resolver.resolve(path, file.module, reference)
            fact = reference.fact
            if code:
                gaps.add(Gap(code, file.id, fact.id))
                continue
            kind = fact.kind
            if reference.owner is not None and reference.owner.kind == "test" and kind == "call":
                kind = "test"
            if not add(Edge(file.id, files[target].id, kind, fact.span, fact.id,
                            target_fact.id if target_fact else "")):
                return edges
        if file.kind == "interface":
            peer = files.get(path[:-1])
            if peer and peer.status == "covered" and not add(
                Edge(file.id, peer.id, "interface", _FIRST_LINE, file.facts[0].id if file.facts else "")
            ):
                return edges
    for path, references in docs.items():
        file = files[path]
        for target, span in references:
            if target in files:
                if not add(Edge(file.id, files[target].id, "document_reference", span, file.facts[0].id)):
                    return edges
            else:
                gaps.add(Gap("unavailable_document_target", file.id, file.facts[0].id))
        if file.kind == "instructions":
            parent = path.rpartition("/")[0]
            for target in syntax:
                if (not parent or target.startswith(parent + "/")) and not add(
                    Edge(file.id, files[target].id, "instructions", _FIRST_LINE, file.facts[0].id)
                ):
                    return edges
    for doc in documents:
        file = files.get(doc.path)
        if file is None or file.status != "covered" or doc.path not in docs and file.kind != "interface":
            gaps.add(Gap("unavailable_document"))
            continue
        for path in doc.applies_to:
            peer = files.get(path)
            if peer is None or peer.status != "covered":
                gaps.add(Gap("unavailable_document_target", file.id))
                continue
            fact = file.facts[0] if file.facts else None
            if not add(Edge(file.id, peer.id, doc.kind, fact.span if fact else _FIRST_LINE,
                            fact.id if fact else "", trusted=doc.trusted)):
                return edges
    return edges


def _normalize_documents(documents, scope, limits):
    result = set()
    for index, document in enumerate(islice(documents, limits.max_files + 1)):
        if index >= limits.max_files or type(document) is not DocumentLink:
            return (), True
        if (
            not _path(document.path) or document.path not in scope
            or type(document.kind) is not str or document.kind not in _DOCUMENT_KINDS
            or type(document.trusted) is not bool or type(document.applies_to) is not tuple
            or len(document.applies_to) > limits.max_files
        ):
            return (), True
        if any(not _path(path) or path not in scope for path in document.applies_to):
            return (), True
        result.add(replace(document, applies_to=tuple(sorted(set(document.applies_to)))))
    return tuple(sorted(result, key=lambda d: (d.path, d.kind, d.applies_to, d.trusted))), False


def _graph(snapshot, files=(), edges=(), gaps=()):
    files = tuple(files)
    edges = tuple(sorted(edges))
    reverse = tuple(sorted(edges, key=lambda edge: (edge.target, edge)))
    graph = Graph("", snapshot, files, edges, reverse, tuple(sorted(gaps)))
    return replace(graph, identity=digest(asdict(graph)))


def build_graph(
    repository: str | Path,
    *,
    commit: str,
    tree: str,
    paths: Iterable[str],
    limits: Limits = _DEFAULT_LIMITS,
    module_roots: tuple[str, ...] = (".", "src"),
    documents: Iterable[DocumentLink] = (),
    syntax_cache: MutableMapping[str, dict] | None = None,
) -> Graph:
    """Build one in-memory graph from a host's exact authorized paths and pins."""
    if type(limits) is not Limits or any(
        type(value) is not int or not 0 < value <= getattr(_MAX, key)
        for key, value in vars(limits).items()
    ):
        raise ValueError("invalid_extraction_limits")
    if type(module_roots) is not tuple or len(module_roots) > 16 or not all(
        _path(root) or root == "." for root in module_roots
    ):
        raise ValueError("invalid_module_roots")
    roots = tuple(sorted(set(module_roots), key=lambda root: (-len(root), root)))
    commit, tree = _pin(commit), _pin(tree)
    if isinstance(paths, (str, bytes)):
        raise TypeError("invalid_scope")
    selected = tuple(islice(paths, limits.max_files + 1))
    scope = tuple(sorted({p for p in selected if _path(p)}))
    snapshot = Snapshot(commit, tree, digest(scope), roots, _GRAMMAR,
                        EXTRACTOR_VERSION, RESOLUTION_VERSION, limits)
    if len(selected) > limits.max_files:
        return _graph(replace(snapshot, scope_digest=digest(())), gaps=(Gap("file_limit"),))
    if not scope:
        return _graph(snapshot, gaps=(Gap("unavailable_scope"),))
    if not commit or not tree or len(commit) != len(tree):
        return _graph(snapshot, gaps=(Gap("invalid_pin"),))
    configured, invalid_docs = _normalize_documents(documents, set(scope), limits)
    deadline = monotonic() + 30
    try:
        root = Path(repository).resolve(strict=True)
        if not ((root / ".git").exists() or (root / "objects").is_dir()):
            raise _GitGap("git_unavailable")
        entries = _listed(root, deadline, commit, tree, scope)
        sizes = _sizes(root, deadline, entries)
    except _GitGap as exc:
        return _graph(snapshot, gaps=(Gap(str(exc)),))
    except (OSError, UnicodeError, ValueError, RuntimeError):
        return _graph(snapshot, gaps=(Gap("git_unavailable"),))
    files, syntax, docs, gaps = _extract_files(root, deadline, entries, sizes, snapshot, syntax_cache)
    if len(entries) != len(scope) or any(not _path(p) for p in selected):
        gaps.add(Gap("unavailable_scope"))
    if invalid_docs:
        gaps.add(Gap("unavailable_document"))
    edges = _edges(files, syntax, docs, configured, gaps, limits.max_graph_edges)
    return _graph(snapshot, files.values(), edges, gaps)
