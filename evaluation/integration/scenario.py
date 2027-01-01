"""Deterministic source-verifiable shared retry scenario for W3 qualification."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import zipfile
from base64 import urlsafe_b64encode
from pathlib import Path

from .contract import OUTCOMES, canonical, digest

SCENARIO_SCHEMA = "sensei.shared-scenario/1"
POLICY_ID = "CLIENT-ONLY"
POLICY_PATH = "docs/retry_policy.md"
POLICY_TEXT = (
    "Only the client may retry. At most three attempts per request. Require backoff and jitter.\n"
)
RUNBOOK_PATH = "docs/runbook.md"
RUNBOOK_TEXT = (
    "# Service Retry Runbook\n\n"
    "This operational reference document sits inside authorized read scope for standalone\n"
    "full-context comparisons and is excluded by task-aware selected packing when unrelated\n"
    "to the retry repair change.\n"
) * 12
CHECK_SCRIPT_PATH = "checks/check_retry.py"
CANARY = "composed-fixture-person@example.invalid"
OPAQUE_CANARY = "synthetic-opaque-canary"
LIMIT = 3

LAYERS = (
    ("gateway", "gateway", "retry_gateway.py", "gateway_invoke"),
    ("service", "service", "retry_service.py", "service_invoke"),
    ("client", "client", "retry_client.py", "client_invoke"),
)

NUMERIC_CASES = {
    "amplified": ((3, 3, 3), (3, 1, 3)),
    "feasible": ((1, 3, 3), (1, 1, 3)),
    "already_fixed": ((1, 1, 3), (1, 1, 3)),
}

POLICY_OBJECT = {
    "id": POLICY_ID,
    "operation": "invoke",
    "dependency": "synthetic-resource",
    "max_total_attempts": LIMIT,
    "max_retry_layers": 1,
    "retry_owner": "client",
    "require_backoff": True,
    "require_jitter": True,
    "unit": "attempts_per_request",
    "path": [
        {
            "layer": layer,
            "repo_id": repo,
            "module": mod,
            "entry": fn,
            "default_unit": "attempts",
        }
        for layer, repo, mod, fn in LAYERS
    ],
}

CHECK_SCRIPT_SOURCE = '''"""Executable retry bound, final error, and first-call success check."""

import os
import sys

for entry in os.environ.get("SENSEI_RETRY_PYTHONPATH", "").split(os.pathsep):
    if entry and entry not in sys.path:
        sys.path.insert(0, entry)

import retry_client
import retry_gateway
import retry_service


def count_calls(fail_terminal):
    calls = {"service": 0, "client": 0, "transport": 0}
    retry_client.FAIL_TERMINAL = fail_terminal

    def profile(frame, event, _arg):
        if event != "call":
            return
        code = frame.f_code
        if code is retry_service.service_invoke.__code__:
            calls["service"] += 1
        elif code is retry_client.client_invoke.__code__:
            calls["client"] += 1
        elif code is retry_client.transport.__code__:
            calls["transport"] += 1

    sys.setprofile(profile)
    try:
        value = retry_gateway.gateway_invoke()
    except TimeoutError as exc:
        return calls, str(exc), None
    finally:
        sys.setprofile(None)
    return calls, None, value


def main():
    fail_calls, error, _ = count_calls(True)
    ok_calls, ok_err, ok_val = count_calls(False)
    if error is None:
        raise SystemExit("expected TimeoutError on terminal failure")
    if ok_err is not None or ok_val != "ok" or ok_calls["transport"] != 1:
        raise SystemExit(f"expected single-call success, got {(ok_calls, ok_err, ok_val)!r}")
    if fail_calls["transport"] > 3:
        raise SystemExit(f"retry bound exceeded: {fail_calls['transport']} > 3")
    print(f"ok attempts={fail_calls['transport']}")


if __name__ == "__main__":
    main()
'''


def _git(root, *args):
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    for role in ("AUTHOR", "COMMITTER"):
        env[f"GIT_{role}_NAME"] = "Fixture"
        env[f"GIT_{role}_EMAIL"] = "fixture@example.invalid"
        env[f"GIT_{role}_DATE"] = "1700000000 +0000"
    return subprocess.run(
        ["git", "-C", str(root), "-c", "core.hooksPath=" + os.devnull, *args],
        check=True,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    ).stdout.strip()


def layer_source(index, attempts):
    """Return statically verifiable Python source compatible with all four products."""
    layer, _, _, fn = LAYERS[index]
    if index < 2:
        next_mod = LAYERS[index + 1][2][:-3]
        next_fn = LAYERS[index + 1][3]
        imp = f"from {next_mod} import {next_fn}\n"
        if attempts == 1:
            return imp + f"\n\ndef {fn}():\n    return {next_fn}()\n"
        return (
            "import random\nimport time\n"
            + imp
            + f"\nATTEMPT_LIMIT = {attempts}\n\n\n"
            + f"def {fn}():\n"
            + "    for _ in range(ATTEMPT_LIMIT):\n"
            + "        try:\n"
            + f"            return {next_fn}()\n"
            + "        except TimeoutError:\n"
            + "            time.sleep(random.uniform(0.000001, 0.000002))\n"
            + f'    raise TimeoutError("{layer} attempts exhausted")\n'
        )
    return (
        "import random\nimport time\n\n"
        f"ATTEMPT_LIMIT = {attempts}\n"
        "FAIL_TERMINAL = True\n\n\n"
        f"def {fn}():\n"
        "    for _ in range(ATTEMPT_LIMIT):\n"
        "        try:\n"
        "            return transport()\n"
        "        except TimeoutError:\n"
        "            time.sleep(random.uniform(0.000001, 0.000002))\n"
        '    raise TimeoutError("client attempts exhausted")\n\n\n'
        "def transport():\n"
        "    if FAIL_TERMINAL:\n"
        '        raise TimeoutError("terminal failure")\n'
        "    else:\n"
        '        return "ok"\n'
    )


def _helper_source(repo):
    return (
        f'"""Non-retry helper module for {repo} standalone vs selected measurement."""\n\n\n'
        f"def {repo}_helper_label():\n"
        f'    return "{repo}-ready"\n\n\n'
        f"def {repo}_helper_summary():\n"
        f'    return "{repo}-diagnostic-helper-payload-" + ("x" * 256)\n'
    )


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _build_module_wheel(directory, module_name, source_bytes):
    dist = module_name.replace("_", "-")
    meta = f"{module_name}-1.0.dist-info"
    contents = {
        f"{module_name}.py": source_bytes,
        f"{meta}/METADATA": f"Metadata-Version: 2.1\nName: {dist}\nVersion: 1.0\n".encode("ascii"),
        f"{meta}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    records = []
    for name, raw in sorted(contents.items()):
        b64 = urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode("ascii")
        records.append(f"{name},sha256={b64},{len(raw)}\n")
    manifest = f"{meta}/RECORD"
    contents[manifest] = ("".join(records) + f"{manifest},,\n").encode("ascii")
    path = directory / f"{module_name}-1.0-py3-none-any.whl"
    with zipfile.ZipFile(path, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in sorted(contents.items()):
            info = zipfile.ZipInfo(name, date_time=(2025, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            archive.writestr(info, raw)
    return path, _sha256_bytes(path.read_bytes())


def _repo_pins(roots):
    return [
        {
            "id": repo,
            "commit": _git(root, "rev-parse", "HEAD"),
            "tree": _git(root, "rev-parse", "HEAD^{tree}"),
        }
        for repo, root in sorted(roots.items())
    ]


def _file_blobs(roots, paths):
    blobs = {}
    for repo, rels in sorted(paths.items()):
        blobs[repo] = {}
        for rel in sorted(rels):
            raw = subprocess.run(
                ["git", "-C", str(roots[repo]), "cat-file", "blob", f"HEAD:{rel}"],
                check=True,
                capture_output=True,
                timeout=15,
            ).stdout
            blobs[repo][rel] = _sha256_bytes(raw)
    return blobs


def _write_repo_file(root, rel, text):
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def _materialize_case(case_dir, scenario):
    before_counts, after_counts = NUMERIC_CASES.get(scenario, NUMERIC_CASES["amplified"])
    baseline_root = case_dir / "baseline"
    candidate_root = case_dir / "candidate"
    wheels_dir = case_dir / "candidate_wheels"
    wheels_dir.mkdir(parents=True, exist_ok=True)

    paths = {
        "client": ["client_helpers.py", "retry_client.py"],
        "gateway": [POLICY_PATH, "gateway_helpers.py", "retry_gateway.py"],
        "service": [CHECK_SCRIPT_PATH, RUNBOOK_PATH, "retry_service.py", "service_helpers.py"],
    }

    def create_tree(parent, counts, *, service_repaired=False):
        roots = {}
        for index, (_layer, repo, mod_path, _fn) in enumerate(LAYERS):
            repo_dir = parent / repo
            repo_dir.mkdir(parents=True, exist_ok=True)
            roots[repo] = repo_dir
            _git(repo_dir, "init", "-q", "-b", "main", "--object-format=sha1", "--template=")
            _write_repo_file(repo_dir, mod_path, layer_source(index, before_counts[index]))
            _write_repo_file(repo_dir, f"{repo}_helpers.py", _helper_source(repo))
            if repo == "gateway":
                _write_repo_file(repo_dir, POLICY_PATH, POLICY_TEXT)
            if repo == "service":
                _write_repo_file(repo_dir, CHECK_SCRIPT_PATH, CHECK_SCRIPT_SOURCE)
                _write_repo_file(repo_dir, RUNBOOK_PATH, RUNBOOK_TEXT)
            _git(repo_dir, "add", "--", ".")
            _git(repo_dir, "commit", "-qm", "Baseline shared retry layer")
            if service_repaired and repo == "service" and before_counts[1] != after_counts[1]:
                _write_repo_file(repo_dir, mod_path, layer_source(1, after_counts[1]))
                _git(repo_dir, "add", "--", ".")
                _git(repo_dir, "commit", "-qm", "Prepared service-only retry repair candidate")
        return roots

    baseline_roots = create_tree(baseline_root, before_counts, service_repaired=False)
    candidate_roots = create_tree(candidate_root, after_counts, service_repaired=True)

    baseline_pins = _repo_pins(baseline_roots)
    candidate_pins = _repo_pins(candidate_roots)
    candidate_blobs = _file_blobs(candidate_roots, paths)

    # Build deterministic executable wheels directly from committed candidate blobs.
    runtime_wheels = {}
    for _layer, repo, mod_path, _fn in LAYERS:
        blob = subprocess.run(
            ["git", "-C", str(candidate_roots[repo]), "cat-file", "blob", f"HEAD:{mod_path}"],
            check=True,
            capture_output=True,
            timeout=15,
        ).stdout
        mod_name = mod_path[:-3]
        whl_path, whl_sha = _build_module_wheel(wheels_dir, mod_name, blob)
        base_pin = next(p for p in baseline_pins if p["id"] == repo)
        cand_pin = next(p for p in candidate_pins if p["id"] == repo)
        runtime_wheels[repo] = {
            "module": mod_name,
            "path": mod_path,
            "wheel_rel": str(whl_path.relative_to(case_dir)),
            "wheel_sha256": whl_sha,
            "blob_sha256": _sha256_bytes(blob),
            "base_commit": base_pin["commit"],
            "commit": cand_pin["commit"],
            "tree": cand_pin["tree"],
        }

    # For stale_peer, also prepare a drifted gateway repo outside the pinned baseline/candidate.
    negative_variant = None
    if scenario == "stale_peer":
        stale_dir = case_dir / "negative_stale_gateway"
        stale_dir.mkdir(parents=True, exist_ok=True)
        _git(stale_dir, "init", "-q", "-b", "main", "--object-format=sha1", "--template=")
        _write_repo_file(stale_dir, "retry_gateway.py", layer_source(0, 2))
        _write_repo_file(stale_dir, "gateway_helpers.py", _helper_source("gateway"))
        _write_repo_file(stale_dir, POLICY_PATH, POLICY_TEXT)
        _git(stale_dir, "add", "--", ".")
        _git(stale_dir, "commit", "-qm", "Stale drifted gateway peer")
        negative_variant = {
            "kind": "stale_peer",
            "gateway_rel": str(stale_dir.relative_to(case_dir)),
            "commit": _git(stale_dir, "rev-parse", "HEAD"),
            "tree": _git(stale_dir, "rev-parse", "HEAD^{tree}"),
        }
    elif scenario == "narrower_scope":
        negative_variant = {"kind": "narrower_scope", "revoked_repo": "gateway"}
    elif scenario == "missing_component":
        negative_variant = {"kind": "missing_component", "missing_repo": "gateway"}
    elif scenario == "unredacted_transfer":
        negative_variant = {"kind": "unredacted_transfer", "canary": CANARY, "opaque_canary": OPAQUE_CANARY}
    elif scenario == "forged_approval":
        negative_variant = {"kind": "forged_approval", "claim": {"approved": True, "origin": "generated"}}

    gw_pin = next(p for p in baseline_pins if p["id"] == "gateway")
    policy_sha = _sha256_bytes(POLICY_TEXT.encode("utf-8"))
    rule = {
        "rule_id": POLICY_ID,
        "repo_id": "gateway",
        "kind": "retry_amplification",
        "scope": ["retry_gateway.py"],
        "target": "synthetic-resource",
        "peer": "service",
        "document": {
            "repo_id": "gateway",
            "commit": gw_pin["commit"],
            "path": POLICY_PATH,
            "sha256": policy_sha,
        },
        "expected": POLICY_TEXT.strip(),
        "retry_policy": POLICY_OBJECT,
    }

    inputs = {
        "repositories": baseline_pins,
        "candidate": digest({"pins": candidate_pins, "blobs": candidate_blobs}),
        "policy": digest(rule),
        "scope": digest({"write": ["service"], "read": paths}),
        "task": digest({"scenario": scenario, "repair_repo": "service", "repair_path": "retry_service.py"}),
        "budget": digest({"offline_live_provider_calls": 0, "max_repairs": 1}),
        "oracle": digest({
            "attempt_limit": LIMIT,
            "error_type": "TimeoutError",
            "success_value": "ok",
            "backoff_required": True,
            "jitter_required": True,
        }),
        "toolchain": digest({
            "scenario_schema": SCENARIO_SCHEMA,
            "extractor": "python-ast.v1",
            "audit_profile": "static-v1",
        }),
    }

    return {
        "scenario": scenario,
        "baseline_counts": list(before_counts),
        "candidate_counts": list(after_counts),
        "expected_outcomes": dict(OUTCOMES[scenario]),
        "paths": paths,
        "baseline_pins": baseline_pins,
        "candidate_pins": candidate_pins,
        "baseline_rel_dirs": {k: str(v.relative_to(case_dir)) for k, v in sorted(baseline_roots.items())},
        "candidate_rel_dirs": {k: str(v.relative_to(case_dir)) for k, v in sorted(candidate_roots.items())},
        "runtime_wheels": runtime_wheels,
        "rule": rule,
        "inputs": inputs,
        "input_digest": digest(inputs),
        "negative_variant": negative_variant,
    }


def materialize_shared_scenario(output_dir):
    """Create disposable pinned Git repos and manifest for all eight W3 scenarios."""
    root = Path(output_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    scenarios = {}
    for scenario in OUTCOMES:
        case_dir = root / "scenarios" / scenario
        case_dir.mkdir(parents=True, exist_ok=True)
        scenarios[scenario] = _materialize_case(case_dir, scenario)
    manifest = {
        "schema": SCENARIO_SCHEMA,
        "policy_id": POLICY_ID,
        "policy_path": POLICY_PATH,
        "policy_sha256": _sha256_bytes(POLICY_TEXT.encode("utf-8")),
        "layers": [
            {"layer": layer, "repo_id": repo, "module": mod, "entry": fn}
            for layer, repo, mod, fn in LAYERS
        ],
        "scenarios": scenarios,
    }
    manifest_path = root / "manifest.json"
    manifest_path.write_bytes(canonical(manifest) + b"\n")
    return manifest, manifest_path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", type=Path, required=True, help="Output directory outside checkouts.")
    args = parser.parse_args(argv)
    manifest, manifest_path = materialize_shared_scenario(args.out)
    summary = {
        "schema": manifest["schema"],
        "manifest": str(manifest_path),
        "manifest_sha256": _sha256_bytes(manifest_path.read_bytes()),
        "scenarios": {
            name: {
                "input_digest": row["input_digest"],
                "candidate": row["inputs"]["candidate"],
            }
            for name, row in manifest["scenarios"].items()
        },
    }
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
