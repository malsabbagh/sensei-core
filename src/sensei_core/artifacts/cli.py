"""Operator-selected snapshot files. Never discover peer credentials or settings."""

import json

from . import SnapshotError, export_snapshot, verify_snapshot
from .projection import envelope_for, project_graphs, verify_exchange
from .storage import publish, read_document
from .wire import canonical, check, decode, grants


def _execute(args):
    grant = decode(read_document(args.grant))
    roots = decode(read_document(args.roots))
    if args.snapshot_action == "verify":
        raw = read_document(args.snapshot)
        if args.envelope is not None:
            return verify_exchange(read_document(args.envelope), raw, grant=grant, roots=roots)
        return verify_snapshot(raw, grant=grant, roots=roots)
    from ..knowledge.index import Grant, index
    from .source import _check_root

    paths = grants(grant, reader=False)
    check(
        roots.keys() == paths.keys() and all(type(p) is str and p for p in roots.values()), "denied"
    )
    check(
        grant["producer"] == "sensei-core" and grant["extractor"] == "python-ast.v1", "incompatible"
    )
    check((args.cache_parent is None) == (args.trust_domain is None), "denied")
    for pin in grant["repositories"]:
        _check_root(roots[pin["id"]], pin)
    graphs = {}
    reuse = 0
    for pin in grant["repositories"]:
        rid = pin["id"]
        result = index(
            roots[rid],
            commit=pin["commit"],
            tree=pin["tree"],
            grant=Grant(
                args.trust_domain or "ephemeral",
                rid,
                grant["policy_digest"],
                tuple(sorted(paths[rid])),
            ),
            cache_parent=args.cache_parent,
            workspace_root=args.directory,
            no_cache=args.cache_parent is None,
        )
        graphs[rid] = result.graph
        reuse += int(result.report["status"] == "hit")
    record = project_graphs(graphs, grant=grant, roots=roots)
    consumer = {**grant, "snapshot_digest": record["digest"]}
    export_snapshot(args.directory, record, grant=consumer, roots=roots)
    envelope = envelope_for(record)
    publish(args.directory, envelope["identity"], canonical(envelope))
    return {
        "status": "exported" if not record["omissions"] else "incomplete",
        "digest": record["digest"],
        "envelope": envelope["identity"],
        "facts": len(record["facts"]),
        "omissions": record["omissions"],
        "cached_graphs": reuse,
    }


def _run(args):
    try:
        result = _execute(args)
    except SnapshotError as exc:
        result = {"status": str(exc)}
    except (OSError, ValueError, RuntimeError, RecursionError, TypeError):
        result = {"status": "invalid"}
    print(json.dumps(result, sort_keys=True) if args.json else result["status"])
    return int(result["status"] not in {"verified", "exported"})


def add_cli(operations):
    from ..cli import SingleValue

    for name in ("export", "verify"):
        parser = operations.add_parser(
            name, help=f"{name} a scope-limited offline knowledge snapshot"
        )
        for flag in ("--roots", "--grant"):
            parser.add_argument(flag, action=SingleValue, required=True)
        if name == "verify":
            parser.add_argument("--snapshot", action=SingleValue, required=True)
            parser.add_argument("--envelope", action=SingleValue)
        else:
            parser.add_argument("--directory", action=SingleValue, required=True)
            parser.add_argument("--cache-parent", action=SingleValue)
            parser.add_argument("--trust-domain", action=SingleValue)
        parser.add_argument("--json", action="store_true")
        parser.set_defaults(handler=_run, snapshot_action=name)
