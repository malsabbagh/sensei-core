"""Run the five installed offline probes. These observations leave migration on hold."""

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
            timeout=300,
            stdin=subprocess.DEVNULL,
        )
    if child.returncode != 0:
        print(f"Probe failed for {name}. Run that check separately.", file=sys.stderr)
        raise ValueError("probe failed")
    return json.loads(child.stdout)


def run(builds, wheels):
    # Only the source-only evaluation package, never src/, is placed on the path.
    sys.path.insert(0, str(HERE.parent))
    from integration import evaluate
    from integration.contract import DISTRIBUTIONS, PRODUCTS, SCHEMA

    check(set(wheels) == set(builds) == set(DISTRIBUTIONS))
    doc = {
        "schema": SCHEMA,
        "builds": builds,
        "qualifications": {},
        "projection": None,
        "rows": [],
        "targets": [],
    }
    verified = evaluate(doc, wheels=wheels)
    check(all(row["status"] == "wheel_verified" for row in verified["builds"].values()))
    members = {name: check_members(name, wheels[name], builds[name]) for name in DISTRIBUTIONS}
    checks = {}
    for label, flags in (("snapshot", ()), ("shared", ("--single-repository",))):
        witness = probe("compare.py", *flags)
        check(
            witness["passed"]
            and all(witness["readers"][p].get("evidence") == "installed_offline" for p in PRODUCTS)
        )
        checks[label] = witness
    shared = checks["shared"]
    doc["projection"] = {
        "snapshot_digest": shared["snapshot_digest"],
        "extractions": shared["extractions"],
        "readers": {p: shared["readers"][p]["results"]["allowed"] for p in PRODUCTS},
        "evidence": "installed_offline",
    }
    checks["privacy"] = probe("check_privacy.py")
    checks["static_retry"] = probe("retry_pilot.py")
    checks["observed_retry"] = probe("qa_pilot.py")
    matrix = evaluate(doc, wheels=wheels)
    check(matrix["projection"]["status"] == "projection_verified")
    # Receipt, recovery, platform and vendor proofs must be supplied separately.
    check(matrix["decision"] == "hold")
    return {
        "schema": "sensei.installed-probes/1",
        "passed": True,
        "verified_package_members": members,
        "checks": checks,
        "matrix": matrix,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--builds", required=True)
    parser.add_argument("--wheel", required=True, action="append", metavar="PRODUCT=FILE")
    args = parser.parse_args()
    try:
        sys.path.insert(0, str(HERE.parent))
        from integration import read_document

        paths = {}
        for pair in args.wheel:
            name, separator, path = pair.partition("=")
            check(separator and name not in paths and path)
            paths[name] = path
        result = run(read_document(args.builds), paths)
    except (
        ValueError,
        TypeError,
        OSError,
        KeyError,
        PackageNotFoundError,
        subprocess.SubprocessError,
    ):
        print(json.dumps({"passed": False, "decision": "hold"}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
