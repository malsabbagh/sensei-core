"""Project bounded, authorized graph records into independently verifiable facts."""

from dataclasses import asdict, replace
from hashlib import sha256

from .. import __version__, contracts
from . import create_snapshot, verify_snapshot
from .wire import _SYMBOL, MAX_FACTS, canonical, check, decode, grants, identity


def _projections(graph):
    files = {f.id: f for f in graph.files}
    names = {(f.id, fact.id): fact.name for f in graph.files for fact in f.facts if fact.name}
    for file in graph.files:
        if file.status != "covered":
            continue
        for fact in file.facts:
            if fact.kind in {"function", "class", "method", "test"}:
                yield (file, fact.span, "test" if fact.kind == "test" else "symbol", fact.name, "")
            elif fact.kind == "document":
                yield (file, fact.span, "rule", file.kind, "")
    for edge in graph.edges:
        source, target = files[edge.source], files[edge.target]
        if source.status != "covered" or target.status != "covered":
            continue
        if edge.kind in {"call", "import", "test"}:
            owner = source.module or "module"
            target_name = names.get((target.id, edge.target_fact))
            destination = target.module or "module"
            if target_name:
                destination += "." + target_name
            yield (source, edge.span, edge.kind, owner, destination)
        elif edge.kind in {
            "contract",
            "policy",
            "instructions",
            "interface",
            "adr",
            "document_reference",
        }:
            yield (source, edge.span, "rule", edge.kind, target.module or target.kind)


def project_graphs(graphs, *, grant, roots):
    """Use freshly authorized K1/K2 results. Never widen a graph's access."""
    from ..knowledge._records import EXTRACTOR_VERSION, RESOLUTION_VERSION, Graph, digest

    paths = grants(grant, reader=False)
    check(type(graphs) is dict and graphs.keys() == paths.keys(), "denied")
    check(
        grant["producer"] == "sensei-core" and grant["extractor"] == "python-ast.v1", "incompatible"
    )
    rows = {}
    sources = {}
    omissions = 0
    for pin in grant["repositories"]:
        repo = pin["id"]
        graph = graphs[repo]
        check(type(graph) is Graph, "invalid")
        check(graph.identity == digest(asdict(replace(graph, identity=""))), "stale")
        snap = graph.snapshot
        check((snap.commit, snap.tree) == (pin["commit"], pin["tree"]), "stale")
        check(
            snap.extractor_version == EXTRACTOR_VERSION
            and snap.resolution_version == RESOLUTION_VERSION,
            "incompatible",
        )
        check(snap.scope_digest == digest(sorted(paths[repo])), "denied")
        represented = {file.path for file in graph.files}
        check(represented <= paths[repo], "denied")
        missing = paths[repo] - represented
        # Normal extraction already records gaps for unavailable inventory.
        # A graph claiming complete coverage must account for the whole grant.
        omissions += len(graph.gaps) or len(missing)
        for file, span, kind, subject, target in _projections(graph):
            sources[repo, file.path] = (file.blob, file.evidence_digest)
            if not _SYMBOL.fullmatch(subject) or (target and not _SYMBOL.fullmatch(target)):
                omissions += 1
                continue
            row = {
                "repo": repo,
                "path": file.path,
                "start": span.line,
                "end": span.end_line,
                "kind": kind,
                "subject": subject,
                "target": target,
                "origin": "declared" if kind == "rule" else "observed",
                "confidence": "exact",
            }
            rows[identity(row)] = row
            check(len(rows) <= MAX_FACTS, "incomplete")
    if not rows and not omissions:
        omissions = 1
    record = create_snapshot(
        grant=grant, roots=roots, facts=list(rows.values()), omissions=omissions
    )
    for row in record["facts"]:
        check(sources[row["repo"], row["path"]] == (row["blob"], row["evidence_digest"]), "stale")
    return record


def envelope_for(record):
    """Create a closed F2 reference to the canonical projection bytes."""
    payload = {
        "kind": "knowledge.v1",
        "items": [{"id": "snapshot", "digest": sha256(canonical(record)).hexdigest()}],
    }
    pins = record["repositories"]
    out = {
        "version": {"major": 1, "minor": 0},
        "features": {"required": ["envelope.v1", "knowledge.v1"], "optional": []},
        "producer": {"id": record["producer"], "version": __version__},
        "repository": {
            "id": pins[0]["id"],
            "trees": [{"role": p["id"], "oid": p["tree"]} for p in pins],
        },
        "scope_digest": record["scope_digest"],
        "policy": {"id": "local.v1", "digest": record["policy_digest"], "decision": "allow"},
        "provenance": {"extractor": record["extractor"], "evidence_digest": record["digest"]},
        "coverage": "complete" if record["coverage"] == "complete" else "partial",
        "redaction": record["redaction"],
        "payload": payload,
        "content_digest": sha256(canonical(payload)).hexdigest(),
    }
    out["identity"] = identity(out, "identity")
    return out


def verify_exchange(envelope: bytes, raw: bytes, *, grant, roots):
    """Require both a negotiated reference and an independently admissible artifact."""
    verdict = contracts.validate(envelope, require=("knowledge.v1",))
    if verdict["status"] not in ("ok", "missing_evidence"):
        return {"status": "incompatible" if verdict["status"] == "unsupported" else "invalid"}
    report = verify_snapshot(raw, grant=grant, roots=roots)
    if "digest" not in report:
        return report
    record = decode(raw)
    if raw != canonical(record) or decode(envelope) != envelope_for(record):
        return {"status": "invalid"}
    return report
