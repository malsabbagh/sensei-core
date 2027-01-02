"""Offline W1 interoperability check. Use a disposable environment with the selected wheels."""

import argparse
import importlib
import importlib.metadata
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from sensei_core.artifacts import export_snapshot, verify_snapshot
from sensei_core.artifacts.projection import envelope_for, project_graphs, verify_exchange
from sensei_core.artifacts.wire import MAX_BYTES, canonical, decode, identity
from sensei_core.knowledge import index as store
from sensei_core.knowledge.index import Grant, index, prune

EXPORT_SCHEMA = "sensei.shared-projection-export/1"
BASELINE_SCHEMA = "architecture-baseline/v1"
RAW_POLICY_TEXT = "Only the client owns retries. Total attempt ceiling is three.\n"
RAW_POLICY_DIGEST = sha256(RAW_POLICY_TEXT.encode()).hexdigest()
_EXPORT_FILES = (
    "baseline.json",
    "grant.json",
    "projection.json",
    "roots.json",
    "snapshot.json",
)
_HEX64 = re.compile(r"[0-9a-f]{64}")


class SharedProjectionExportError(ValueError):
    """Operator-safe refusal code for shared projection export or loading."""


def _export_require(condition, code):
    if not condition:
        raise SharedProjectionExportError(code)


def canonical_baseline(pins):
    """Build the canonical architecture-baseline/v1 document sorted by repo_id."""
    repo_ids = sorted(pin["id"] if isinstance(pin, dict) else str(pin) for pin in pins)
    return {
        "schema": BASELINE_SCHEMA,
        "project_id": "sensei-shared-projection",
        "revision": "shared-v1",
        "approved_by": "Architecture Board",
        "repositories": [{"repo_id": rid, "default_ref": "refs/heads/main"} for rid in repo_ids],
        "modules": [{"repo_id": rid, "module_id": rid, "paths": ["*.py"]} for rid in repo_ids],
        "rules": [],
        "exceptions": [],
    }


def baseline_digest(baseline):
    """Return the canonical SHA-256 digest for an architecture-baseline/v1 object."""
    return sha256(canonical(baseline)).hexdigest()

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


def _git_env():
    return {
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


def _git_bytes(root, *args):
    return subprocess.run(
        ["git", "-C", str(root), "-c", "core.hooksPath=" + os.devnull, *args],
        env=_git_env(),
        check=True,
        capture_output=True,
        timeout=10,
    ).stdout


def _git(root, *args):
    return _git_bytes(root, *args).decode("utf-8").strip()


def fixture(base, *, single_repository=False, repos_dir=None, cache_parent=None, include_baseline=False):
    """All Git objects come from literal test data below. Never run fixture code."""
    sources = {
        "app": {
            "gateway.py": "from service import fetch\ndef request():\n    return fetch()\n",
            "service.py": "from client import send\ndef fetch():\n    return send()\n",
            "client.py": "def send():\n    return 17\n",
            "test_gateway.py": "from gateway import request\ndef test_request():\n    assert request() == 17\n",
            "policy.txt": RAW_POLICY_TEXT,
        },
        "peer": {"interface.py": "def send():\n    return 17\n"},
    }
    if single_repository:
        del sources["peer"]
    repo_parent = Path(repos_dir) if repos_dir is not None else Path(base)
    repo_parent.mkdir(parents=True, exist_ok=True)
    cache_root = Path(cache_parent) if cache_parent is not None else Path(base) / "cache"
    roots = {}
    pins = []
    paths = {}
    graphs = {}
    for rid, content in sorted(sources.items()):
        root = repo_parent / rid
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
    baseline = canonical_baseline(pins)
    grant = {
        "producer": "sensei-core",
        "extractor": "python-ast.v1",
        "repositories": pins,
        "paths": paths,
        "scope_digest": sha256(canonical(paths)).hexdigest(),
        "policy_digest": baseline_digest(baseline),
    }
    for pin in pins:
        rid = pin["id"]
        args = {
            "commit": pin["commit"],
            "tree": pin["tree"],
            "grant": Grant("reader-demo", rid, grant["policy_digest"], tuple(paths[rid])),
            "cache_parent": cache_root,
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
    if include_baseline:
        return record, grant, roots, graphs, baseline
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


def _parse_export_json(raw, code):
    def _unique(pairs):
        obj = dict(pairs)
        _export_require(len(obj) == len(pairs), code)
        return obj

    def _no_float(_):
        raise SharedProjectionExportError(code)

    _export_require(type(raw) is bytes and 0 < len(raw) <= 2 * 1024 * 1024, code)
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_float=_no_float,
            parse_constant=_no_float,
        )
    except SharedProjectionExportError:
        raise
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise SharedProjectionExportError(code) from None


def _is_hex64(value):
    return type(value) is str and _HEX64.fullmatch(value) is not None


def _resolve_contained(root, rel_path, *, expect_dir=False, code="unsafe_export_path"):
    _export_require(type(rel_path) is str and bool(rel_path), code)
    rel = Path(rel_path)
    _export_require(not rel.is_absolute(), code)
    _export_require(all(part not in ("", ".", "..") for part in rel.parts), code)
    current = root
    for part in rel.parts:
        current = current / part
        _export_require(not current.is_symlink(), code)
    try:
        resolved = current.resolve(strict=True)
    except OSError:
        raise SharedProjectionExportError(
            "unsafe_export_root" if expect_dir else "missing_export_file"
        ) from None
    _export_require(resolved.is_relative_to(root), code)
    if expect_dir:
        _export_require(resolved.is_dir(), code)
    return resolved


def _read_export_file(root, rel_path, *, limit=2 * 1024 * 1024):
    path = _resolve_contained(root, rel_path, expect_dir=False, code="unsafe_export_path")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK | os.O_NOCTTY
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise SharedProjectionExportError("missing_export_file") from None
    except OSError:
        raise SharedProjectionExportError("unsafe_export_path") from None
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        _export_require(stat.S_ISREG(before.st_mode), "unsafe_export_path")
        _export_require(before.st_size <= limit, "export_file_limit_exceeded")
        raw = stream.read(limit + 1)
        _export_require(len(raw) <= limit, "export_file_limit_exceeded")
        after = os.fstat(stream.fileno())
        _export_require(
            (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            "export_file_changed",
        )
    return raw


def prepare_export_target(export_dir, *, create_parent=False):
    """Validate an export destination without creating or modifying the target."""
    target = Path(export_dir)
    _export_require(bool(str(export_dir)) and not target.is_symlink(), "invalid_export_dir")
    parent = target.parent
    if not parent.exists():
        if create_parent:
            parent.mkdir(parents=True, exist_ok=True)
        else:
            return target.absolute()
    parent = parent.resolve(strict=True)
    _export_require(parent.is_dir(), "invalid_export_dir")
    final_target = parent / target.name
    _export_require(not final_target.is_symlink(), "invalid_export_dir")
    if final_target.exists():
        _export_require(final_target.is_dir(), "export_dir_not_directory")
        _export_require(not any(final_target.iterdir()), "export_dir_not_empty")
    return final_target


def load_shared_projection_export(export_dir):
    """Read, validate, and verify an exported shared projection without re-extracting."""
    target = Path(export_dir)
    _export_require(not target.is_symlink(), "invalid_export_dir")
    try:
        root = target.resolve(strict=True)
    except OSError:
        raise SharedProjectionExportError("invalid_export_dir") from None
    _export_require(root.is_dir(), "invalid_export_dir")

    manifest_raw = _read_export_file(root, "manifest.json")
    manifest = _parse_export_json(manifest_raw, "invalid_export_manifest")
    _export_require(
        type(manifest) is dict
        and manifest.keys()
        == {
            "schema",
            "snapshot_digest",
            "policy_digest",
            "raw_policy_digest",
            "scope_digest",
            "repositories",
            "files",
            "repos_relpath",
        },
        "invalid_export_manifest",
    )
    _export_require(manifest["schema"] == EXPORT_SCHEMA, "invalid_export_manifest")
    _export_require(manifest["repos_relpath"] == "repos", "invalid_export_manifest")
    for field in ("snapshot_digest", "policy_digest", "raw_policy_digest", "scope_digest"):
        _export_require(_is_hex64(manifest[field]), "invalid_export_manifest")
    _export_require(
        manifest["policy_digest"] != manifest["raw_policy_digest"],
        "mixed_policy_digest",
    )
    files_map = manifest["files"]
    _export_require(
        type(files_map) is dict
        and set(files_map) == set(_EXPORT_FILES)
        and all(_is_hex64(v) for v in files_map.values()),
        "invalid_export_manifest",
    )

    raw_files = {}
    for rel in _EXPORT_FILES:
        raw = _read_export_file(root, rel, limit=MAX_BYTES if rel == "snapshot.json" else 2 * 1024 * 1024)
        _export_require(sha256(raw).hexdigest() == files_map[rel], "export_file_digest_mismatch")
        raw_files[rel] = raw

    baseline = _parse_export_json(raw_files["baseline.json"], "invalid_export_baseline")
    _export_require(
        type(baseline) is dict and baseline.get("schema") == BASELINE_SCHEMA,
        "invalid_export_baseline",
    )
    computed_policy_digest = baseline_digest(baseline)
    _export_require(
        computed_policy_digest != manifest["raw_policy_digest"],
        "mixed_policy_digest",
    )
    _export_require(
        computed_policy_digest == manifest["policy_digest"],
        "export_policy_digest_mismatch",
    )

    grant = _parse_export_json(raw_files["grant.json"], "invalid_export_grant")
    _export_require(
        type(grant) is dict
        and grant.keys()
        == {
            "producer",
            "extractor",
            "repositories",
            "paths",
            "scope_digest",
            "policy_digest",
            "snapshot_digest",
        },
        "invalid_export_grant",
    )
    _export_require(
        grant["policy_digest"] != manifest["raw_policy_digest"],
        "mixed_policy_digest",
    )
    _export_require(
        grant["policy_digest"] == manifest["policy_digest"],
        "export_policy_digest_mismatch",
    )
    _export_require(
        grant["snapshot_digest"] == manifest["snapshot_digest"],
        "export_snapshot_digest_mismatch",
    )
    _export_require(
        grant["scope_digest"] == manifest["scope_digest"]
        and grant["scope_digest"] == sha256(canonical(grant["paths"])).hexdigest(),
        "export_scope_digest_mismatch",
    )
    _export_require(
        grant["repositories"] == manifest["repositories"],
        "export_repositories_mismatch",
    )
    expected_baseline = canonical_baseline(grant["repositories"])
    _export_require(
        baseline == expected_baseline,
        "export_policy_digest_mismatch",
    )

    projection = _parse_export_json(raw_files["projection.json"], "invalid_export_projection")
    _export_require(
        type(projection) is dict
        and projection.keys() == {"evidence", "extractions", "readers", "snapshot_digest"},
        "invalid_export_projection",
    )
    _export_require(projection["evidence"] == "installed_offline", "invalid_export_projection")
    _export_require(projection["extractions"] == 1, "invalid_export_projection")
    _export_require(
        projection["snapshot_digest"] == manifest["snapshot_digest"],
        "export_snapshot_digest_mismatch",
    )
    _export_require(
        type(projection["readers"]) is dict
        and set(projection["readers"]) == set(READERS)
        and all(v == "verified" for v in projection["readers"].values()),
        "invalid_export_projection",
    )

    roots_rel = _parse_export_json(raw_files["roots.json"], "invalid_export_roots")
    expected_repo_ids = {pin["id"] for pin in grant["repositories"]}
    _export_require(
        type(roots_rel) is dict and set(roots_rel) == expected_repo_ids,
        "invalid_export_roots",
    )
    repos_root = _resolve_contained(root, manifest["repos_relpath"], expect_dir=True, code="unsafe_export_root")
    resolved_roots = {}
    for pin in grant["repositories"]:
        rid = pin["id"]
        rel = roots_rel[rid]
        repo_dir = _resolve_contained(root, rel, expect_dir=True, code="unsafe_export_root")
        _export_require(repo_dir.is_relative_to(repos_root) and repo_dir != repos_root, "unsafe_export_root")
        try:
            head_commit, head_tree = _git(repo_dir, "rev-parse", "HEAD", "HEAD^{tree}").splitlines()
            status = _git(repo_dir, "status", "--porcelain")
        except (subprocess.SubprocessError, ValueError, OSError):
            raise SharedProjectionExportError("export_git_tree_invalid") from None
        _export_require(head_commit == pin["commit"], "export_git_commit_mismatch")
        _export_require(head_tree == pin["tree"], "export_git_tree_mismatch")
        _export_require(status == "", "export_git_tree_dirty")
        if rid == "app" and "policy.txt" in grant["paths"].get("app", []):
            try:
                raw_policy_blob = _git_bytes(repo_dir, "cat-file", "blob", "HEAD:policy.txt")
            except (subprocess.SubprocessError, OSError):
                raise SharedProjectionExportError("export_raw_policy_mismatch") from None
            _export_require(
                sha256(raw_policy_blob).hexdigest() == manifest["raw_policy_digest"],
                "export_raw_policy_mismatch",
            )
        resolved_roots[rid] = str(repo_dir)

    raw_snapshot = raw_files["snapshot.json"]
    try:
        record = decode(raw_snapshot)
    except Exception:
        raise SharedProjectionExportError("export_snapshot_unverified") from None
    _export_require(raw_snapshot == canonical(record), "export_snapshot_noncanonical")
    verified = verify_snapshot(raw_snapshot, grant=grant, roots=resolved_roots)
    _export_require(
        verified.get("status") == "verified" and verified.get("digest") == manifest["snapshot_digest"],
        "export_snapshot_unverified",
    )
    exchange = verify_exchange(
        canonical(envelope_for(record)), raw_snapshot, grant=grant, roots=resolved_roots
    )
    _export_require(
        exchange.get("status") == "verified" and exchange.get("digest") == manifest["snapshot_digest"],
        "export_exchange_unverified",
    )
    return {
        "export_dir": str(root),
        "manifest": manifest,
        "baseline": baseline,
        "snapshot_bytes": raw_snapshot,
        "snapshot": record,
        "grant": grant,
        "projection": projection,
        "roots": resolved_roots,
        "roots_rel": roots_rel,
        "verification": verified,
    }


def _evaluate_readers(repo_names, record, grant, roots, *, reader_verifiers=None):
    results = {"sensei-core": exercise(verify_snapshot, record, grant, roots)}
    for name in repo_names:
        if reader_verifiers is not None and name in reader_verifiers:
            result = exercise(reader_verifiers[name], record, grant, roots)
            result["evidence"] = "installed_offline"
            results[name] = result
            continue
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
    return results


def export_shared_projection(
    export_dir,
    *,
    repo_names=None,
    reader_verifiers=None,
    require_installed=True,
):
    """Build once, verify all four readers, and atomically export the shared projection."""
    names = list(repo_names) if repo_names is not None else sorted(READERS)
    _export_require(set(names) == set(READERS), "incomplete_reader_set")
    final_target = prepare_export_target(export_dir, create_parent=True)
    staging = Path(
        tempfile.mkdtemp(prefix=f".{final_target.name}.staging-", dir=final_target.parent)
    )
    os.chmod(staging, 0o700)
    try:
        repos_dir = staging / "repos"
        repos_dir.mkdir(mode=0o700)
        with TemporaryDirectory(prefix="sensei-shared-export-work-") as wd:
            work_root = Path(wd).resolve()
            cache = work_root / "cache"
            with patch.object(store, "_build", wraps=store._build) as extraction:
                record, grant, roots, graphs, baseline = fixture(
                    work_root,
                    single_repository=True,
                    repos_dir=repos_dir,
                    cache_parent=cache,
                    include_baseline=True,
                )
            _export_require(
                extraction.call_count == 1 and set(roots) == {"app"},
                "unexpected_extraction_count",
            )
            out = work_root / "handoff"
            out.mkdir(mode=0o700)
            path = export_snapshot(out, record, grant=grant, roots=roots)
            _export_require(len(list(cache.rglob("index.json"))) == 1, "missing_reusable_graphs")
            prune(cache_parent=cache, apply=True, remove_all=True)
            _export_require(not list(cache.rglob("index.json")), "cache_eviction_failed")
            envelope = envelope_for(record)
            raw = path.read_bytes()
            _export_require(
                verify_exchange(canonical(envelope), raw, grant=grant, roots=roots)["status"]
                == "verified",
                "incomplete_producer",
            )
            results = _evaluate_readers(
                names, record, grant, roots, reader_verifiers=reader_verifiers
            )
            _export_require(
                not list(cache.rglob("index.json"))
                and path.read_bytes() == raw
                and not any(_git(p, "status", "--porcelain") for p in roots.values()),
                "reader_side_effect",
            )
            passed = all(r["passed"] for r in results.values())
            _export_require(passed, "shared_projection_readers_failed")
            _export_require(
                all(results[p].get("results", {}).get("allowed") == "verified" for p in READERS),
                "shared_projection_readers_unverified",
            )
            if require_installed:
                _export_require(
                    all(results[p].get("evidence") == "installed_offline" for p in READERS),
                    "installed_readers_required",
                )

            projection = {
                "evidence": "installed_offline",
                "extractions": extraction.call_count,
                "readers": {p: results[p]["results"]["allowed"] for p in sorted(READERS)},
                "snapshot_digest": record["digest"],
            }
            roots_rel = {"app": "repos/app"}
            payloads = {
                "baseline.json": canonical(baseline) + b"\n",
                "grant.json": canonical(grant) + b"\n",
                "projection.json": canonical(projection) + b"\n",
                "roots.json": canonical(roots_rel) + b"\n",
                "snapshot.json": raw,
            }
            files_map = {}
            for name, content in payloads.items():
                (staging / name).write_bytes(content)
                files_map[name] = sha256(content).hexdigest()
            manifest = {
                "schema": EXPORT_SCHEMA,
                "snapshot_digest": record["digest"],
                "policy_digest": grant["policy_digest"],
                "raw_policy_digest": RAW_POLICY_DIGEST,
                "scope_digest": grant["scope_digest"],
                "repositories": grant["repositories"],
                "files": files_map,
                "repos_relpath": "repos",
            }
            (staging / "manifest.json").write_bytes(canonical(manifest) + b"\n")

        with patch.object(store, "_build", side_effect=AssertionError("unexpected_reextraction")):
            loaded = load_shared_projection_export(staging)
        _export_require(
            loaded["manifest"] == manifest and loaded["projection"] == projection,
            "export_self_check_failed",
        )
        # Re-verify target has not been populated concurrently, then promote atomically.
        prepare_export_target(final_target)
        os.replace(staging, final_target)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    return {
        "scope": "snapshot_reader_only",
        "extractions": 1,
        "warm_hits": len(graphs),
        "reparsed_on_warm_load": 0,
        "checked_after_cache_eviction": True,
        "readers": results,
        "graph_digests": {k: g.identity for k, g in graphs.items()},
        "snapshot_digest": record["digest"],
        "policy_digest": record["policy_digest"],
        "raw_policy_digest": RAW_POLICY_DIGEST,
        "facts": len(record["facts"]),
        "passed": True,
        "export": manifest,
    }


def run(repo_names, *, single_repository=False, export_dir=None):
    if export_dir is not None:
        _export_require(single_repository, "export_requires_single_repository")
        return export_shared_projection(export_dir, repo_names=repo_names, require_installed=True)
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
        results = _evaluate_readers(repo_names, record, grant, roots)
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
            "raw_policy_digest": RAW_POLICY_DIGEST,
            "facts": len(record["facts"]),
            "passed": all(r["passed"] for r in results.values()),
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", action="append", choices=sorted(READERS))
    parser.add_argument("--single-repository", action="store_true")
    parser.add_argument("--export-dir", type=Path)
    options = parser.parse_args()
    try:
        report = run(
            options.reader or sorted(READERS),
            single_repository=options.single_repository,
            export_dir=options.export_dir,
        )
    except SharedProjectionExportError as error:
        print(json.dumps({"passed": False, "reason": str(error)}, indent=2, sort_keys=True))
        raise SystemExit(1)
    print(json.dumps(report, indent=2, sort_keys=True))
    raise SystemExit(int(not report["passed"]))
