"""Run offline probes on all five installed packages and keep migration on hold."""

import argparse
import json
import os
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent


class InvalidBuildPins(ValueError):
    """Missing or malformed build pins for the installed probes."""


class SharedExportFailure(ValueError):
    """Operator-safe refusal code propagated from shared projection export."""


def check(condition):
    if not condition:
        raise ValueError("installed verification failed")


def check_members(name, path, pin):
    """Match installed pure Python package bytes to an explicit verified wheel."""
    dist = distribution(name)
    check(dist.version == pin["version"])
    with ZipFile(path) as archive:
        members = [
            p for p in archive.infolist() if ".dist-info/" not in p.filename and not p.is_dir()
        ]
        check(0 < len(members) <= 20000)
        check(sum(m.file_size for m in members) <= 256 * 1024 * 1024)
        owned = {str(f) for f in dist.files or []}
        for member in members:
            check(member.filename in owned)
            actual = Path(dist.locate_file(member.filename))
            check(actual.resolve(strict=True).is_relative_to(Path(sys.prefix).resolve()))
            check(
                actual.stat().st_size == member.file_size
                and actual.read_bytes() == archive.read(member)
            )
    return len(members)


def probe(name, *options):
    with TemporaryDirectory() as tmp:
        env = {
            "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"],
            "HOME": tmp,
            "TMPDIR": tmp,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ALLOW_PROTOCOL": "",
            "PIP_NO_INDEX": "1",
            "PIP_NO_CACHE_DIR": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "UV_OFFLINE": "1",
            "UV_NO_CACHE": "1",
            "LC_ALL": "C",
        }
        child = subprocess.run(
            [sys.executable, "-IB", HERE / name, *options],
            cwd=tmp,
            env=env,
            capture_output=True,
            check=False,
            timeout=300,
            stdin=subprocess.DEVNULL,
        )
    if child.returncode != 0:
        print(f"Probe failed for {name}. Run that check separately.", file=sys.stderr)
        raise ValueError("probe failed")
    return json.loads(child.stdout)


def _load_compare():
    import importlib.util

    spec = importlib.util.spec_from_file_location("_sensei_snapshots_compare", HERE / "compare.py")
    check(spec is not None and spec.loader is not None)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(builds, wheels, *, export_dir=None):
    from integration import evaluate
    from integration.contract import DISTRIBUTIONS, PRODUCTS, SCHEMA, EvidenceError, validate_input

    if type(builds) is not dict or set(builds) != set(DISTRIBUTIONS):
        raise InvalidBuildPins
    doc = {
        "schema": SCHEMA,
        "builds": builds,
        "qualifications": {},
        "projection": None,
        "rows": [],
        "targets": [],
    }
    try:
        validate_input(doc)
    except EvidenceError:
        raise InvalidBuildPins from None
    compare_mod = _load_compare() if export_dir is not None else None
    try:
        final_export_target = (
            compare_mod.prepare_export_target(export_dir) if compare_mod is not None else None
        )
    except compare_mod.SharedProjectionExportError as error:
        raise SharedExportFailure(str(error)) from None
    check(set(wheels) == set(DISTRIBUTIONS))
    verified = evaluate(doc, wheels=wheels)
    check(all(row["status"] == "wheel_verified" for row in verified["builds"].values()))
    members = {name: check_members(name, wheels[name], builds[name]) for name in DISTRIBUTIONS}

    stage_ctx = None
    if final_export_target is not None:
        try:
            final_export_target = compare_mod.prepare_export_target(export_dir, create_parent=True)
        except compare_mod.SharedProjectionExportError as error:
            raise SharedExportFailure(str(error)) from None
        stage_ctx = TemporaryDirectory(
            prefix=f".{final_export_target.name}.installed-",
            dir=final_export_target.parent,
        )
    try:
        staged_export = Path(stage_ctx.name) / "export" if stage_ctx is not None else None
        checks = {}
        shared_flags = ("--single-repository",)
        if staged_export is not None:
            shared_flags = ("--single-repository", "--export-dir", str(staged_export))
        for label, flags in (("snapshot", ()), ("shared", shared_flags)):
            witness = probe("compare.py", *flags)
            check(
                witness["passed"]
                and all(witness["readers"][p].get("evidence") == "installed_offline" for p in PRODUCTS)
            )
            checks[label] = witness
        shared = checks["shared"]
        check(shared["extractions"] == 1)
        doc["projection"] = {
            "snapshot_digest": shared["snapshot_digest"],
            "extractions": shared["extractions"],
            "readers": {p: shared["readers"][p]["results"]["allowed"] for p in PRODUCTS},
            "evidence": "installed_offline",
        }
        export_manifest = None
        if staged_export is not None:
            try:
                loaded = compare_mod.load_shared_projection_export(staged_export)
            except compare_mod.SharedProjectionExportError as error:
                raise SharedExportFailure(str(error)) from None
            check(
                loaded["manifest"]["snapshot_digest"] == shared["snapshot_digest"]
                and loaded["manifest"]["policy_digest"] == shared["policy_digest"]
                and loaded["projection"] == doc["projection"]
            )
            export_manifest = loaded["manifest"]
        checks["privacy"] = probe("check_privacy.py")
        checks["privacy_corpus"] = probe("privacy_score.py")
        checks["routes"] = probe("routes.py")
        checks["static_retry"] = probe("retry_pilot.py")
        checks["observed_retry"] = probe("qa_pilot.py", "--qualify-shared-candidate")
        shared_candidate = checks["observed_retry"]["controls"]["service_only"]["shared_candidate"]
        check(
            shared_candidate["deployment"] == "hold"
            and shared_candidate["numeric_static_join"] == "unverified"
            and set(shared_candidate["readers"]) == set(PRODUCTS)
            and all(row["allowed"] == "verified" for row in shared_candidate["readers"].values())
        )
        matrix = evaluate(doc, wheels=wheels)
        check(matrix["projection"]["status"] == "projection_verified")
        # Receipt, recovery, platform and vendor proofs must be supplied separately.
        check(matrix["decision"] == "hold")
        if final_export_target is not None and staged_export is not None:
            try:
                compare_mod.prepare_export_target(final_export_target)
            except compare_mod.SharedProjectionExportError as error:
                raise SharedExportFailure(str(error)) from None
            os.replace(staged_export, final_export_target)
    finally:
        if stage_ctx is not None:
            stage_ctx.cleanup()

    result = {
        "schema": "sensei.installed-probes/1",
        "passed": True,
        "verified_package_members": members,
        "checks": checks,
        "matrix": matrix,
    }
    if export_manifest is not None:
        result["export"] = export_manifest
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--builds", required=True)
    parser.add_argument("--wheel", required=True, action="append", metavar="PRODUCT=FILE")
    parser.add_argument("--export-dir", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        # The evaluator ships as a sibling source directory. Isolated mode does
        # not add it to sys.path, and the product wheels remain the import source.
        evaluator = HERE.parent
        check((evaluator / "integration" / "__init__.py").is_file())
        sys.path.insert(0, str(evaluator))
        from integration import read_document
        from integration.contract import EvidenceError

        paths = {}
        for pair in args.wheel:
            name, separator, path = pair.partition("=")
            check(separator and name not in paths and path)
            paths[name] = path
        try:
            builds = read_document(args.builds)
        except EvidenceError:
            raise InvalidBuildPins from None
        result = run(builds, paths, export_dir=args.export_dir)
    except InvalidBuildPins:
        reason = "invalid_build_pins"
    except SharedExportFailure as error:
        reason = str(error)
    except (
        ValueError,
        TypeError,
        OSError,
        KeyError,
        PackageNotFoundError,
        ImportError,
        subprocess.SubprocessError,
    ):
        reason = "installed_verification_failed"
    else:
        print(json.dumps(result, sort_keys=True))
        return 0
    print(json.dumps({"passed": False, "decision": "hold", "reason": reason}, sort_keys=True))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
