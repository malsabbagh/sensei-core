"""Build and qualify two pinned checkouts using a pre-staged wheelhouse."""

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile

_SHA = re.compile(r"[0-9a-f]{40}")
_MAX_REPORT_BYTES = 1_048_576
_MAX_METRIC = (1 << 53) - 1
_METRICS = (
    ("assigned", "Assigned cases"),
    ("verified_successes", "Verified outcomes"),
    ("first_attempt_successes", "First-attempt successes"),
    ("noops", "No-op cases"),
    ("correct_holds", "Correct holds"),
    ("false_holds", "False holds"),
    ("repairs", "Simulated repairs"),
    ("payload_bytes", "Simulated payload bytes"),
    ("simulated_calls", "Simulated calls"),
    ("model_calls", "Model calls"),
    ("simulated_spend_micro_usd", "Simulated spend (micro-USD)"),
)
_PARITY = ("assigned", "verified_successes", "first_attempt_successes", "noops", "correct_holds")
_ZERO = ("false_holds", "bypasses", "unsafe_omission_cases", "forbidden_selection_cases", "model_calls")
_BUILD_WHEEL = "from setuptools.build_meta import build_wheel; import sys; build_wheel(sys.argv[1])"


class QualificationError(ValueError):
    """Fixed status codes safe for CI output."""


def _require(condition, code):
    if not condition:
        raise QualificationError(code)


def _environment(temp):
    return {
        "PATH": os.environ["PATH"],
        "LC_ALL": os.environ.get("LC_ALL", "C"),
        "TZ": "UTC",
        "TMPDIR": str(temp),
        "PYTHONDONTWRITEBYTECODE": "1",
        "UV_NO_CONFIG": "1",
        "UV_NO_CACHE": "1",
        "UV_OFFLINE": "1",
        "UV_PYTHON_DOWNLOADS": "never",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "SOURCE_DATE_EPOCH": "1700000000",
    }


def _run(args, *, env, cwd, timeout, failure, show_tests=False):
    try:
        result = subprocess.run(
            args, env=env, cwd=cwd, check=False, timeout=timeout,
            stdout=sys.stderr if show_tests else subprocess.PIPE,
            stderr=sys.stderr if show_tests else subprocess.PIPE,
        )
    except (OSError, subprocess.SubprocessError):
        raise QualificationError(failure) from None
    _require(result.returncode == 0, failure)
    return result.stdout


def _archive(checkout, revision, target, env):
    _require(type(revision) is str and _SHA.fullmatch(revision), "invalid_source_pin")
    actual = _run(
        ["git", "rev-parse", "--verify", "HEAD"], env=env, cwd=checkout, timeout=10,
        failure="source_pin_unavailable",
    )
    _require(actual.strip() == revision.encode("ascii"), "source_pin_mismatch")
    target.mkdir()
    with TemporaryFile() as payload:
        try:
            subprocess.run(
                ["git", "archive", "--format=tar", revision], stdout=payload, stderr=subprocess.DEVNULL,
                cwd=checkout, env=env, check=True, timeout=30,
            )
            payload.seek(0)
            with tarfile.open(fileobj=payload, mode="r:") as archive:
                archive.extractall(target, filter="data")
        except (OSError, subprocess.SubprocessError, tarfile.TarError):
            raise QualificationError("unable_to_archive_pinned_source") from None


def _python_env(root, lock, wheelhouse, env):
    _run([sys.executable, "-I", "-B", "-m", "venv", root], env=env, cwd=root.parent, timeout=60,
         failure="build_environment_failed")
    python = root / "bin" / "python"
    _run(
        [python, "-I", "-B", "-m", "pip", "--isolated", "--disable-pip-version-check", "install",
         "--no-index", "--no-cache-dir", "--only-binary=:all:", "--no-deps", "--require-hashes",
         "--find-links", wheelhouse, "--requirement", lock],
        env=env, cwd=root, timeout=90, failure="locked_offline_install_failed",
    )
    return python


def _build(python, source, wheel_dir, prefix, env):
    wheel_dir.mkdir()
    _run([python, "-I", "-B", "-c", _BUILD_WHEEL, wheel_dir], env=env, cwd=source, timeout=120,
         failure="wheel_build_failed")
    artifacts = list(wheel_dir.iterdir())
    _require(len(artifacts) == 1 and artifacts[0].is_file() and not artifacts[0].is_symlink()
             and artifacts[0].name.startswith(prefix + "-") and artifacts[0].suffix == ".whl",
             "unexpected_wheel_inventory")
    return artifacts[0]


def _file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _metric(lane, name):
    value = lane[name]
    if name == "simulated_spend_micro_usd" and value is None:
        return None
    _require(type(value) is int and 0 <= value <= _MAX_METRIC, "invalid_comparison_metric")
    return value


def _summary(raw, exit_code, *, pins, wheels, expected_platform):
    _require(exit_code in (0, 1), "qualification_did_not_produce_a_comparison")
    _require(len(raw) <= _MAX_REPORT_BYTES, "qualification_report_too_large")
    try:
        report = json.loads(raw)
        _require(report["schema"] == "sensei.code.context-qualification/1"
                 and report["evidence"] == "installed_offline_subset"
                 and report["decision"] == "hold", "unexpected_qualification_scope")
        _require(report["w3"] == {"product": "code-sensei", "qualification": 195, "status": "unverified"},
                 "unexpected_qualification_scope")
        for name in ("sensei-core", "code-sensei"):
            _require(report["builds"][name] == {"revision": pins[name], "sha256": wheels[name]},
                     "reported_wheel_pin_mismatch")
        environment = report["environment"]
        full_env, selected_env = environment["full"], environment["selected"]
        _require(full_env["sensei_core"] is None and bool(selected_env["sensei_core"])
                 and full_env["code_sensei"] == selected_env["code_sensei"]
                 and full_env["platform"] == selected_env["platform"] == expected_platform,
                 "unexpected_comparison_environment")
        comparison = report["comparison"]
        full, selected = comparison["full"], comparison["selected"]
        metrics = {name: (_metric(full, name), _metric(selected, name)) for name, _ in _METRICS}
        zero_effects = all(_metric(lane, name) == 0 for lane in (full, selected) for name in _ZERO)
        regressions = comparison["regressions"]
        _require(type(regressions) is list and len(regressions) <= 1_024, "invalid_comparison_regressions")
    except QualificationError:
        raise
    except (KeyError, TypeError, ValueError, RecursionError):
        raise QualificationError("invalid_qualification_report") from None

    passed = (
        exit_code == 0 and report["comparison_status"] == "compared" and not regressions
        and comparison["baseline_verified"] is True and metrics["assigned"][0] > 0
        and all(metrics[name][0] == metrics[name][1] for name in _PARITY)
        and zero_effects
    )
    prefix = "passed" if passed else "failed"
    lines = [
        f"## Installed Code offline comparison {prefix}",
        "",
        f"- Core revision `{pins['sensei-core']}` and wheel SHA-256 `{wheels['sensei-core']}`",
        f"- Code revision `{pins['code-sensei']}` and wheel SHA-256 `{wheels['code-sensei']}`",
        f"- Frozen baseline {'verified' if comparison['baseline_verified'] is True else 'unverified'}",
        f"- Reported regressions {len(regressions)}",
        "",
        "| Metric | Standalone | Selected |",
        "| --- | ---: | ---: |",
    ]
    for name, label in _METRICS:
        values = ["unavailable" if value is None else str(value) for value in metrics[name]]
        lines.append(f"| {label} | {values[0]} | {values[1]} |")
    lines.extend(("", "W3 migration eligibility remains unverified.", ""))
    return "\n".join(lines), passed


def qualify(*, core, core_revision, code, code_revision, wheelhouse):
    wheelhouse = wheelhouse.resolve(strict=True)
    _require(wheelhouse.is_dir(), "wheelhouse_required")
    with TemporaryDirectory(prefix="core-code-ci-") as scratch:
        root = Path(scratch).resolve()
        temp = root / "temp"
        temp.mkdir()
        env = _environment(temp)
        core_src, code_src = root / "core-source", root / "code-source"
        _archive(core, core_revision, core_src, env)
        _archive(code, code_revision, code_src, env)
        core_python = _python_env(root / "core-env", core_src / "scripts/installed-ci-tools.lock",
                                  wheelhouse, env)
        code_python = _python_env(root / "code-env", code_src / "requirements-dev.lock", wheelhouse, env)
        env["PATH"] = str(core_python.parent) + os.pathsep + env["PATH"]
        core_wheel = _build(core_python, core_src, root / "core-wheel", "sensei_core", env)
        code_wheel = _build(code_python, code_src, root / "code-wheel", "code_sensei", env)
        pins = {"sensei-core": core_revision, "code-sensei": code_revision}
        wheels = {"sensei-core": _file_digest(core_wheel), "code-sensei": _file_digest(code_wheel)}
        _run(
            [core_python, "-I", "-B", "-m", "pip", "--isolated", "--disable-pip-version-check", "install",
             "--no-index", "--no-cache-dir", "--no-deps", core_wheel],
            env=env, cwd=core_src, timeout=45, failure="core_wheel_install_failed",
        )
        _run(
            [core_python, "-B", "-m", "unittest", "discover", "-s", "tests"],
            env=env, cwd=core_src, timeout=300, failure="core_unit_tests_failed", show_tests=True,
        )
        args = [
            code_python, "-B", "-m", "evaluation.context_qualification",
            "--code-wheel", code_wheel, "--code-revision", code_revision, "--code-sha256", wheels["code-sensei"],
            "--core-wheel", core_wheel, "--core-revision", core_revision, "--core-sha256", wheels["sensei-core"],
            "--wheelhouse", wheelhouse,
        ]
        with TemporaryFile() as report:
            try:
                result = subprocess.run(args, cwd=code_src, env=env, timeout=360,
                                        stdout=report, stderr=subprocess.DEVNULL, check=False)
            except (OSError, subprocess.SubprocessError):
                raise QualificationError("qualification_process_failed") from None
            report.seek(0)
            return _summary(report.read(_MAX_REPORT_BYTES + 1), result.returncode, pins=pins, wheels=wheels,
                            expected_platform=platform.system())


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--core-revision", required=True)
    parser.add_argument("--code", type=Path, required=True)
    parser.add_argument("--code-revision", required=True)
    parser.add_argument("--wheelhouse", type=Path, required=True)
    try:
        summary, passed = qualify(**vars(parser.parse_args()))
    except (OSError, QualificationError) as error:
        reason = str(error) if isinstance(error, QualificationError) else "local_inputs_unavailable"
        print(f"## Installed Code offline comparison failed\n\nStatus `{reason}`")
        return 1
    print(summary)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
