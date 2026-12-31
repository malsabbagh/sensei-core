"""Offline W1 interoperability check. Use a disposable environment with the selected wheels."""

import argparse
import importlib
import importlib.metadata
import json
import os
import subprocess
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from sensei_core.artifacts import export_snapshot, verify_snapshot
from sensei_core.artifacts.projection import envelope_for, project_graphs, verify_exchange
from sensei_core.artifacts.wire import canonical, identity
from sensei_core.knowledge import index as store
from sensei_core.knowledge.index import Grant, index, prune

READERS = {
    "code-sensei": "code_sensei",
    "manager-sensei": "manager_sensei",
    "review-sensei": "review_sensei",
    "qa-sensei": "qasensei_v2",
}

# Readers use independent validation and can classify the same failed check differently.
# Accept only the refusal categories supported for each probe.
_PROBE_STATUSES = {
    "allowed": {"verified"},
    "tamper": {"invalid"},
    "wrong_producer": {"denied", "incompatible"},
    "policy_change": {"denied", "stale"},
    "scope_change": {"denied"},
    "revoked_path": {"denied"},
    "missing_peer": {"denied", "incomplete", "invalid"},
    "missing_root": {"denied", "incomplete", "invalid"},
    "exchanged_roots": {"stale", "incomplete"},
    "unsupported_format": {"incompatible"},
    "forged_approval": {"invalid", "incompatible"},
    "coverage_gap": {"incomplete"},
    "forged_source": {"stale", "invalid"},
    "swapped_tree": {"stale"},
    "stale_commit": {"stale", "incomplete"},
}


def _git(root, *args):
    env = {
        "PATH": os.environ["PATH"],
        "LC_ALL": "C",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_AUTHOR_NAME": "Fixture",
        "GIT_COMMITTER_NAME": "Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "1700000000 +0000",
        "GIT_COMMITTER_DATE": "1700000000 +0000",
    }
    return subprocess.run(
        ["git", "-C", root, "-c", "core.hooksPath=" + os.devnull, *args],
        env=env,
        check=True,
        capture_output=True,
        timeout=10,
        text=True,
    ).stdout.strip()


def fixture(base, *, single_repository=False):
    """All Git objects come from literal test data below. Never run fixture code."""
    sources = {
        "app": {
            "gateway.py": "from service import fetch\ndef request():\n    return fetch()\n",
            "service.py": "from client import send\ndef fetch():\n    return send()\n",
            "client.py": "def send():\n    return 17\n",
            "test_gateway.py": "from gateway import request\ndef test_request():\n    assert request() == 17\n",
            "policy.txt": "Only the client owns retries. Total attempt ceiling is three.\n",
        },
        "peer": {"interface.py": "def send():\n    return 17\n"},
    }
    if single_repository:
        del sources["peer"]
    roots = {}
    pins = []
    paths = {}
    graphs = {}
    for rid, content in sorted(sources.items()):
        root = base / rid
        root.mkdir()
        roots[rid] = str(root)
        _git(root, "init", "-q", "--template=", "--object-format=sha1", "-b", "main")
        for name, body in content.items():
            (root / name).write_bytes(body.encode())
        (root / "excluded.py").write_text("def private_symbol(): pass\n", encoding="utf-8")
        _git(root, "add", "--", ".")
        _git(root, "commit", "-q", "-m", "Independent snapshot fixture")
        commit, tree = _git(root, "rev-parse", "HEAD", "HEAD^{tree}").splitlines()
        pins.append({"id": rid, "commit": commit, "tree": tree})
        paths[rid] = sorted(content)
    grant = {
        "producer": "sensei-core",
        "extractor": "python-ast.v1",
        "repositories": pins,
        "paths": paths,
        "scope_digest": sha256(canonical(paths)).hexdigest(),
        "policy_digest": sha256(sources["app"]["policy.txt"].encode()).hexdigest(),
    }
    for pin in pins:
        rid = pin["id"]
        args = {
            "commit": pin["commit"],
            "tree": pin["tree"],
            "grant": Grant("reader-demo", rid, grant["policy_digest"], tuple(paths[rid])),
            "cache_parent": base / "cache",
        }
        first = index(roots[rid], **args)
        reuse = index(roots[rid], **args)
        if (
            first.report["status"] != "stored"
            or first.graph != reuse.graph
            or reuse.report["status"] != "hit"
            or reuse.report["syntax_misses"]
        ):
            raise AssertionError("unverified graph reuse")
        graphs[rid] = reuse.graph
    record = project_graphs(graphs, grant=grant, roots=roots)
    grant["snapshot_digest"] = record["digest"]
    return record, grant, roots, graphs


def probes(record, grant, roots):
    raw = canonical(record)
    if b"private_symbol" in raw or b"excluded.py" in raw or b"return 17" in raw:
        raise AssertionError("projection included unselected source")
    yield "allowed", raw, grant, roots
    yield "tamper", raw.replace(b'"target":', b'"unknown":', 1), grant, roots
    yield "wrong_producer", raw, dict(grant, producer="substitute"), roots
    yield "policy_change", raw, dict(grant, policy_digest="3" * 64), roots
    yield "scope_change", raw, dict(grant, scope_digest="4" * 64), roots
    yield "revoked_path", raw, dict(grant, paths={**grant["paths"], "app": ["client.py"]}), roots
    if "peer" in roots:
        yield "missing_peer", raw, grant, {"app": roots["app"]}
        yield "exchanged_roots", raw, grant, {"app": roots["peer"], "peer": roots["app"]}
    else:
        yield "missing_root", raw, grant, {}
    for label, change in (
        ("unsupported_format", {"schema": "sensei.knowledge/2"}),
        ("forged_approval", {"approved": True}),
        ("coverage_gap", {"omissions": 1, "coverage": "incomplete"}),
    ):
        changed = {**record, **change}
        changed["digest"] = identity(changed)
        yield label, canonical(changed), dict(grant, snapshot_digest=changed["digest"]), roots
    bad = deepcopy(record)
    fact = bad["facts"][0]
    fact["evidence_digest"] = "5" * 64
    fact["id"] = identity(fact, "id")
    bad["facts"].sort(key=lambda r: r["id"])
    bad["digest"] = identity(bad)
    yield "forged_source", canonical(bad), dict(grant, snapshot_digest=bad["digest"]), roots
    bad = deepcopy(record)
    bad["repositories"][0]["tree"] = "6" * 40
    bad["digest"] = identity(bad)
    yield (
        "swapped_tree",
        canonical(bad),
        dict(grant, snapshot_digest=bad["digest"], repositories=bad["repositories"]),
        roots,
    )
    bad = deepcopy(record)
    bad["repositories"][0]["commit"] = "7" * 40
    bad["digest"] = identity(bad)
    yield (
        "stale_commit",
        canonical(bad),
        dict(grant, snapshot_digest=bad["digest"], repositories=bad["repositories"]),
        roots,
    )


def exercise(verify, record, grant, roots):
    statuses = {}
    for name, body, policy, checkouts in probes(record, grant, roots):
        result = verify(body, grant=deepcopy(policy), roots=checkouts.copy())
        status = result["status"]
        if status not in {"verified", "incomplete", "invalid", "incompatible", "denied", "stale"}:
            raise AssertionError("invalid report")
        if any(
            marker in canonical(result) for marker in (b"gateway.py", b"excluded.py", b"return 17")
        ):
            raise AssertionError("unsafe report")
        statuses[name] = status
    return {
        "results": statuses,
        "passed": all(status in _PROBE_STATUSES[name] for name, status in statuses.items()),
    }


def run(repo_names, *, single_repository=False):
    with TemporaryDirectory() as wd:
        root = Path(wd).resolve()
        with patch.object(store, "_build", wraps=store._build) as extraction:
            record, grant, roots, graphs = fixture(root, single_repository=single_repository)
        if extraction.call_count != len(roots):
            raise AssertionError("unexpected number of source graph builds")
        out = root / "handoff"
        out.mkdir(mode=0o700)
        path = export_snapshot(out, record, grant=grant, roots=roots)
        cache = root / "cache"
        if len(list(cache.rglob("index.json"))) != len(roots):
            raise AssertionError("missing reusable graphs")
        prune(cache_parent=cache, apply=True, remove_all=True)
        if list(cache.rglob("index.json")):
            raise AssertionError("index still present")
        envelope = envelope_for(record)
        raw = path.read_bytes()
        if (
            verify_exchange(canonical(envelope), raw, grant=grant, roots=roots)["status"]
            != "verified"
        ):
            raise AssertionError("incomplete producer")
        results = {"sensei-core": exercise(verify_snapshot, record, grant, roots)}
        for name in repo_names:
            try:
                module = importlib.import_module(READERS[name] + ".core_snapshot")
            except ImportError:
                results[name] = {"status": "unverified", "passed": False}
                continue
            result = exercise(module.verify_snapshot, record, grant, roots)
            try:
                distribution = importlib.metadata.distribution(name)
                owned = {distribution.locate_file(f).resolve() for f in distribution.files or []}
                installed = Path(module.__file__).resolve() in owned
            except importlib.metadata.PackageNotFoundError:
                installed = False
            result["evidence"] = "installed_offline" if installed else "source_only"
            if installed:
                result["version"] = distribution.version
            results[name] = result
        if (
            list(cache.rglob("index.json"))
            or path.read_bytes() != raw
            or any(_git(p, "status", "--porcelain") for p in roots.values())
        ):
            raise AssertionError("reader side effect")
        return {
            "scope": "snapshot_reader_only",
            "extractions": extraction.call_count,
            "warm_hits": len(graphs),
            "reparsed_on_warm_load": 0,
            "checked_after_cache_eviction": True,
            "readers": results,
            "graph_digests": {k: g.identity for k, g in graphs.items()},
            "snapshot_digest": record["digest"],
            "policy_digest": record["policy_digest"],
            "facts": len(record["facts"]),
            "passed": all(r["passed"] for r in results.values()),
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", action="append", choices=sorted(READERS))
    parser.add_argument("--single-repository", action="store_true")
    options = parser.parse_args()
    report = run(options.reader or sorted(READERS), single_repository=options.single_repository)
    print(json.dumps(report, indent=2, sort_keys=True))
    raise SystemExit(int(not report["passed"]))
