"""Measure QA's installed retry controls with original, offline fixtures."""

import argparse
import hashlib
import itertools
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from base64 import urlsafe_b64encode
from importlib.resources import files
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

_ROLES = ("gateway", "service", "client")
_REQUIRED = ["RetryBound", "FinalError", "SuccessfulCall"]
_CASES = (
    ("service_only", (3, 3, 3), (3, 1, 3), (27, 9)),
    ("client_owner_fixture", (1, 3, 3), (1, 1, 3), (9, 3)),
    ("unchanged", (1, 1, 3), (1, 1, 3), (3, 3)),
)
_PROBE = "qa_retry_impact_probe"


class PilotError(ValueError):
    """A fixed, payload-free evidence diagnostic."""


class OfflineAudit:
    """Guard this process and detect a launch attempt during denied admission."""

    def __init__(self):
        self.preflight = False
        self.preflight_launches = 0

    def __call__(self, event, arguments):
        if event.startswith("socket."):
            raise PilotError("network_attempt_refused")
        if self.preflight and event in {"subprocess.Popen", "os.system", "os.posix_spawn", "os.exec"}:
            self.preflight_launches += 1
            raise PilotError("denied_preflight_launch")


def _expect(condition, reason):
    if not condition:
        raise PilotError(reason)


def _json(data):
    return json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _git(root, *args):
    environment = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Synthetic fixture",
        "GIT_COMMITTER_NAME": "Synthetic fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "1700000000 +0000",
        "GIT_COMMITTER_DATE": "1700000000 +0000",
    }
    command = ["git", "-C", root, "-c", "core.hooksPath=" + os.devnull, *args]
    return subprocess.run(
        command, check=True, timeout=10, env=environment, capture_output=True,
        stdin=subprocess.DEVNULL,
    ).stdout


def _source(attempts):
    return (
        f"ATTEMPT_LIMIT = {attempts}\n"
        "\n"
        "def invoke(operation, pause):\n"
        "    for index in range(ATTEMPT_LIMIT):\n"
        "        try:\n"
        "            return operation()\n"
        "        except RuntimeError as error:\n"
        "            if index == ATTEMPT_LIMIT - 1 or not getattr(error, 'retryable', False):\n"
        "                raise\n"
        "            pause(7)\n"
    ).encode()


def _commit(root, filename, count, title):
    (root / filename).write_bytes(_source(count))
    _git(root, "add", "--", ".")
    _git(root, "commit", "-q", "-m", title)
    return _git(root, "rev-parse", "HEAD").decode().strip()


def _wheel(directory, module, source):
    dist = module.replace("_", "-")
    meta = f"{module}-1.0.dist-info"
    contents = {
        f"{module}.py": source,
        f"{meta}/METADATA": f"Metadata-Version: 2.1\nName: {dist}\nVersion: 1.0\n".encode(),
        f"{meta}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    if module == _PROBE:
        contents[f"{meta}/entry_points.txt"] = (
            b"[console_scripts]\nqa-retry-impact-probe = qa_retry_impact_probe:main\n"
        )
    manifest = f"{meta}/RECORD"
    records = []
    for name, raw in sorted(contents.items()):
        digest = urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()
        records.append(f"{name},sha256={digest},{len(raw)}\n")
    contents[manifest] = ("".join(records) + f"{manifest},,\n").encode()
    path = directory / f"{module}-1.0-py3-none-any.whl"
    with zipfile.ZipFile(path, mode="x") as archive:
        for name, raw in sorted(contents.items()):
            archive.writestr(zipfile.ZipInfo(name), raw)
    path.chmod(0o400)
    return path, _sha(path.read_bytes())


def _build_phase(directory, initial, target, policy_digest, probe_source, *, qualifier=None):
    directory.mkdir()
    runtime = {}
    pins = {}
    for role, start, finish in zip(_ROLES, initial, target, strict=True):
        module = f"retry_{role}"
        filename = f"{module}.py"
        checkout = directory / role
        checkout.mkdir()
        if qualifier is not None and role == "gateway":
            (checkout / qualifier.POLICY_PATH).write_text(qualifier.POLICY_TEXT, encoding="utf-8")
        _git(checkout, "init", "-q", "--template=", "--object-format=sha1", "-b", "main")
        base = _commit(checkout, filename, start, "Initial synthetic retry layer")
        commit = base
        if start != finish:
            commit = _commit(checkout, filename, finish, "Change synthetic retry layer")
        tree = _git(checkout, "rev-parse", f"{commit}^{{tree}}").decode().strip()
        blob = _git(checkout, "cat-file", "blob", f"{commit}:{filename}")
        _expect(blob == _source(finish), "prebuilt_source_mismatch")
        wheel, wheel_sha = _wheel(directory, module, blob)
        diff = _git(checkout, "diff", "--no-ext-diff", "--no-textconv", "--binary", base, commit, "--")
        material = {"repo_id": role, "commit": commit, "tree": tree}
        receipt = {
            "schema": "sensei.code.build-receipt/1.0",
            "repository": role,
            "base_commit": base,
            "commit": commit,
            "tree": tree,
            "diff_sha256": _sha(diff),
            "output_sha256": wheel_sha,
            "recipe_sha256": _sha(b"sensei-original-fixture-wheel-writer-v1"),
            "materials_sha256": _sha(_json(material)),
            "builder_id": "synthetic-builder",
            "builder_profile": "local-synthetic",
            "producer": "snapshot-pilot",
            "stage": "pre_merge",
            "operation_id": f"fixture-build-{role}",
            "output_kind": "wheel",
            "platform": "py3-none-any",
            "digest_scope": "wheel_archive",
            "digest_algorithm": "sha256",
        }
        runtime[role] = {
            "repo": role, "root": str(checkout), "wheel": str(wheel),
            "commit": commit, "tree": tree, "receipt": receipt,
        }
        pins[f"retry-{role}"] = wheel_sha
    probe, probe_sha = _wheel(directory, _PROBE, probe_source)
    pins["qa-retry-impact-probe"] = probe_sha
    lock = directory / "requirements.lock"
    lock.write_text("".join(f"{name}==1.0 --hash=sha256:{digest}\n" for name, digest in sorted(pins.items())))
    lock.chmod(0o400)
    return {
        "schema": "sensei.qa.client-retry-subject/1.0",
        "policy_digest": policy_digest,
        "runtime": runtime,
        "probe": {"path": str(probe), "sha256": probe_sha},
        "lock": {"path": str(lock), "sha256": _sha(lock.read_bytes())},
        "changed": [role for role, start, end in zip(_ROLES, initial, target, strict=True) if start != end],
    }


def _snapshot(subject, *, omit_gateway=False, source_only=False):
    from sensei_core.artifacts import create_snapshot

    runtime = subject["runtime"]
    repositories = [
        {"id": role, "commit": row["commit"], "tree": row["tree"]}
        for role, row in sorted(runtime.items())
    ]
    roots = {role: row["root"] for role, row in runtime.items()}
    paths = {role: [f"retry_{role}.py"] for role in runtime}
    grant = {
        "producer": "snapshot-pilot", "extractor": "fixture-observations.v1",
        "scope_digest": _sha(_json([repositories, paths])),
        "policy_digest": subject["policy_digest"], "repositories": repositories, "paths": paths,
    }
    facts = [
        {
            "repo": caller, "path": f"retry_{caller}.py", "start": 6, "end": 6,
            "kind": "call", "subject": f"retry_{caller}.invoke", "target": f"retry_{callee}.invoke",
            "origin": "observed", "confidence": "exact",
        }
        for caller, callee in itertools.pairwise(_ROLES)
        if caller != "gateway" or not omit_gateway
    ]
    if source_only:
        from sensei_core.knowledge import build_graph

        # The QA probe binds callbacks at runtime. Their targets are not static source facts.
        grant["extractor"] = "python-ast.v1"
        facts = []
        for pin in repositories:
            role = pin["id"]
            if omit_gateway and role == "gateway":
                continue
            path = f"retry_{role}.py"
            graph = build_graph(roots[role], commit=pin["commit"], tree=pin["tree"], paths=(path,))
            source, = graph.files
            function, = (fact for fact in source.facts if fact.kind == "function" and fact.name == "invoke")
            _expect(source.status == "covered", "shared_candidate_source_unavailable")
            facts.append({
                "repo": role, "path": path, "start": function.span.line, "end": function.span.end_line,
                "kind": "symbol", "subject": function.name, "target": "", "origin": "observed",
                "confidence": "exact",
            })
    record = create_snapshot(grant=grant, roots=roots, facts=facts)
    return _json(record), {**grant, "snapshot_digest": record["digest"]}, roots


def _denied(subject, subject_sha, snapshot, audit):
    from qasensei_v2.architecture.retry_impact import run_retry_impact
    from qasensei_v2.core_snapshot import admit_snapshot

    raw, grant, roots = snapshot
    reduced = {**grant, "paths": {**grant["paths"], "service": []}}
    # Denied credentials and paths cannot lead to Git or fixture process starts.
    audit.preflight = True
    try:
        denied = admit_snapshot(raw, grant=reduced, roots=roots)
        result = run_retry_impact(subject, subject_sha, knowledge=denied, max_checks=3)
    finally:
        audit.preflight = False
    _expect(
        denied.status == "denied"
        and result["status"] == "incomplete"
        and result.get("reason") == "knowledge_denied"
        and result["observations"] == [] and "native_receipt_sha256" not in result
        and audit.preflight_launches == 0,
        "forbidden_grant_not_held",
    )
    return {"admission": "denied", "pilot": "held", "subprocess_launches": audit.preflight_launches}


def _measure(
    subject, expected, *, omit_gateway=False, negative=None, snapshot=None, source_only=False,
):
    from qasensei_v2.architecture.retry_impact import run_retry_impact
    from qasensei_v2.common import canon, normalized_sha
    from qasensei_v2.core_snapshot import admit_snapshot

    if snapshot is None:
        snapshot = _snapshot(subject, omit_gateway=omit_gateway)
    raw, grant, roots = snapshot
    admitted = admit_snapshot(raw, grant=grant, roots=roots)
    _expect(admitted.status == "verified", "snapshot_not_admitted")
    expected_facts = (3 if source_only else 2) - int(omit_gateway)
    _expect(len(admitted.observed) == expected_facts, "snapshot_fact_count_mismatch")
    pin = _sha(canon(subject))
    denied = _denied(subject, pin, snapshot, negative) if negative is not None else None
    result = run_retry_impact(subject, pin, knowledge=admitted, max_checks=3)
    _expect(
        result["status"] == ("passed" if expected <= 3 else "failed"),
        "native_retry_verdict_mismatch",
    )
    selection = result["selection"]
    _expect(
        selection["required"] == selection["selected"] == _REQUIRED
        and selection["missing_required_knowledge_edges"] == (2 if source_only else int(omit_gateway)),
        "native_check_selection_mismatch",
    )
    bound, error, success = result["observations"]
    _expect(
        [row["check_id"] for row in (bound, error, success)] == _REQUIRED
        and all(row["required"] is True for row in (bound, error, success))
        and bound["attempts"] == error["attempts"] == expected
        and bound["status"] == result["status"]
        and error["status"] == success["status"] == "passed"
        and error["error_preserved"] is True
        and success["success_preserved"] is True and success["attempts"] == 1,
        "native_retry_observations_mismatch",
    )
    receipts = {role: normalized_sha(row["receipt"]) for role, row in subject["runtime"].items()}
    _expect(
        result["runtime_receipt_sha256"] == receipts
        and result["candidate_receipt_sha256"] == receipts["service"]
        and result["candidate_wheel_sha256"] == subject["runtime"]["service"]["receipt"]["output_sha256"]
        and result["subject_sha256"] == pin,
        "native_receipt_binding_mismatch",
    )
    owner = result.get("runtime_owner", "unverified")
    jitter = result.get("runtime_jitter", "unverified")
    limitations = set(result["limitations"])
    expected_limitations = {"jitter_unverified"}
    if owner == "unverified":
        expected_limitations.add("retry_owner_unverified")
    _expect(
        owner in ("unverified", "passed" if expected <= 3 else "failed")
        and jitter == "unverified" and limitations == expected_limitations,
        "native_limitations_unverified",
    )
    return {
        "state": result["status"],
        "attempts": bound["attempts"],
        "error_preserved": error["error_preserved"],
        "success_preserved": success["success_preserved"],
        "successful_attempts": success["attempts"],
        "missing_knowledge_edges": selection["missing_required_knowledge_edges"],
        "native_receipt_sha256": result["native_receipt_sha256"],
        "runtime_owner": owner, "runtime_jitter": jitter,
        "layer_calls": bound.get("layer_calls"),
    }, denied


def _pair(directory, initial, changed, counts, policy, probe, audit=None, *, qualifier=None):
    before = _build_phase(directory / "baseline", initial, initial, policy, probe, qualifier=qualifier)
    after = _build_phase(directory / "candidate", initial, changed, policy, probe, qualifier=qualifier)
    detected_changes = [
        role for role in _ROLES if before["runtime"][role]["receipt"] != after["runtime"][role]["receipt"]
    ]
    _expect(detected_changes == after["changed"], "fixture_change_set_mismatch")
    baseline, _ = _measure(before, counts[0])
    omit_gateway = audit is not None
    source_only = qualifier is not None
    snapshot = _snapshot(after, omit_gateway=omit_gateway, source_only=source_only)
    candidate, denied = _measure(
        after, counts[1], omit_gateway=omit_gateway, negative=audit,
        snapshot=snapshot, source_only=source_only,
    )
    result = {"changed": detected_changes, "baseline": baseline, "candidate": candidate}
    if qualifier is not None:
        try:
            result["shared_candidate"] = qualifier.qualify(after, before, snapshot, candidate)
        except qualifier.QualificationError as error:
            raise PilotError(str(error)) from None
    return result, denied


def _qualifier():
    path = Path(__file__).resolve().with_name("shared_retry.py")
    spec = spec_from_file_location("sensei_evaluation_shared_retry", path)
    _expect(spec is not None and spec.loader is not None, "shared_candidate_probe_unavailable")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--qualify-shared-candidate", action="store_true")
    args = parser.parse_args()
    audit = OfflineAudit()
    sys.addaudithook(audit)
    report = {
        "version": 1, "status": "incomplete", "controls": {},
        "limitations": ["synthetic_wheels_only", "jitter_unverified"],
    }
    try:
        from qasensei_v2.architecture.retry import CLIENT_RETRY_POLICY
        from qasensei_v2.common import normalized_sha

        probe = files("qasensei_v2.architecture").joinpath("retry_probe.py").read_bytes()
        policy = normalized_sha(CLIENT_RETRY_POLICY)
        qualifier = _qualifier() if args.qualify_shared_candidate else None
        _expect(CLIENT_RETRY_POLICY["max_total_attempts"] == 3, "unsupported_retry_policy")
        for name, initial, changed, counts in _CASES:
            with tempfile.TemporaryDirectory(prefix="sensei-qa-pilot-") as path:
                directory = Path(path).resolve()
                control, denied = _pair(
                    directory, initial, changed, counts, policy, probe,
                    audit if name == "service_only" else None,
                    qualifier=qualifier if name == "service_only" else None,
                )
                report["controls"][name] = control
                if denied is not None:
                    report["forbidden_grant"] = denied
            _expect(not directory.exists(), "fixture_cleanup_unverified")
        if any(
            control[side]["runtime_owner"] == "unverified"
            for control in report["controls"].values()
            for side in ("baseline", "candidate")
        ):
            report["limitations"].append("retry_owner_unverified")
        report["status"] = "passed"
    except ImportError:
        report["reason"] = "installed_packages_unavailable"
    except PilotError as error:
        report["reason"] = str(error)
    except Exception:  # noqa: BLE001
        report["reason"] = "fixture_or_native_pilot_unavailable"
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
