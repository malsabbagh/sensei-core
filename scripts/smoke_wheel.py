"""Build twice, compare bytes, then exercise a clean install outside the checkout."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(*command, cwd, env):
    return subprocess.run(
        command, cwd=cwd, env=env, check=True, text=True, stdout=subprocess.PIPE
    ).stdout


def package_inventory():
    """Use the Git index as an independent list of expected package files."""
    paths = subprocess.run(
        ["git", "ls-files", "-z", "--", "src/sensei_core"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        timeout=10,
    ).stdout.split(b"\0")
    inventory = {}
    for raw in filter(None, paths):
        path = ROOT / os.fsdecode(raw)
        if path.is_symlink() or path.suffix not in {".py", ".json"}:
            raise RuntimeError("Unsupported package source")
        inventory[path.relative_to(ROOT / "src").as_posix()] = path.read_bytes()
    if not inventory:
        raise RuntimeError("Run the smoke check in a Git checkout")
    return inventory


def build(base, env, inventory):
    project = base / "project"
    shutil.copytree(
        ROOT / "src" / "sensei_core",
        project / "src" / "sensei_core",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    for name in ("pyproject.toml", "README.md"):
        shutil.copyfile(ROOT / name, project / name)
    check(
        sys.executable,
        "-I",
        "-B",
        "-c",
        "from setuptools.build_meta import build_wheel; build_wheel('dist')",
        cwd=project,
        env=env,
    )
    (wheel,) = (project / "dist").glob("*.whl")
    with zipfile.ZipFile(wheel) as archive:
        packaged = [name for name in archive.namelist() if name.startswith("sensei_core/")]
        if sorted(packaged) != sorted(inventory):
            raise RuntimeError("Wheel contents differ from the package inventory")
        for entry in archive.namelist():
            path = Path(entry)
            if path.is_absolute() or ".." in path.parts:
                raise RuntimeError("Unexpected wheel path")
            if path.parts[0] == "sensei_core":
                if archive.read(entry) != inventory[entry]:
                    raise RuntimeError("Packaged file differs from source")
            elif not path.parts[0].endswith(".dist-info"):
                raise RuntimeError("Unexpected wheel member")
            data = archive.read(entry)
            for location in (ROOT, base, Path.home()):
                if len(str(location)) > 1 and os.fsencode(location) in data:
                    raise RuntimeError("Local path in wheel")
    return wheel


def smoke(base, output_dir=None):
    if base.is_relative_to(ROOT):
        raise RuntimeError("Choose a temporary directory outside the checkout")
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(base),
        "PYTHONDONTWRITEBYTECODE": "1",
        "SOURCE_DATE_EPOCH": "1704067200",
        "UV_OFFLINE": "1",
        "UV_NO_CACHE": "1",
    }
    inventory = package_inventory()
    wheel = build(base / "first", env, inventory)
    if wheel.read_bytes() != build(base / "second", env, inventory).read_bytes():
        raise RuntimeError("Non-reproducible wheel")
    python = base / "isolated" / "bin" / "python"
    check(sys.executable, "-I", "-m", "venv", "--without-pip", python.parents[1], cwd=base, env=env)
    check(
        "uv",
        "pip",
        "install",
        "--no-index",
        "--no-deps",
        "--python",
        python,
        wheel,
        cwd=base,
        env=env,
    )
    empty = base / "operator"
    empty.mkdir()

    def cli(*args):
        return check(python.with_name("sensei-core"), *args, cwd=empty, env=env)

    version = cli("--version").strip()
    if version != "sensei-core " + wheel.name.split("-")[1]:
        raise RuntimeError("Entry point and distribution versions differ")
    print(version)
    cli("--help")
    print(cli("doctor", "--json").strip())
    for group, command in (
        ("workspace", "inspect"), ("checkpoint", "verify"), ("models", "list"),
        ("privacy", "sanitize"), ("knowledge", "inspect"), ("knowledge", "index"),
        ("knowledge", "refresh"), ("knowledge", "export"), ("knowledge", "verify"),
        ("context", "select"), ("context", "explain"), ("context", "validate"),
    ):
        cli(group, command, "--help")
    receipts = base / "receipts.json"
    receipts.write_text('{"version":1,"receipts":[]}', encoding="ascii")
    for group, action in (("usage", "report"), ("budget", "status")):
        usage = json.loads(cli(group, action, "--receipts", receipts, "--json"))
        if usage["authority"] != "advisory" or usage["summary"]["receipts"] != 0:
            raise RuntimeError("Receipt report disagrees with the supplied fixture")
    if os.name == "posix":
        cli("init", "--dry-run", "--root", empty / "state")
    if list(empty.iterdir()):
        raise RuntimeError("Read-only command modified operator directory")
    if os.name == "posix":
        state = empty / "state"
        for expected in ("created", "unchanged"):
            if cli("init", "--root", state).strip() != expected:
                raise RuntimeError("Unexpected state initialization result")
        state.rmdir()
    check(
        python,
        "-I",
        "-B",
        "-c",
        """
import sys
from pathlib import Path

def offline(event, args):
    if event.startswith("socket."):
        raise AssertionError("Network access during offline import")

sys.addaudithook(offline)
import sensei_core
from sensei_core import cli, config, contracts, privacy, benchmark
from sensei_core import artifacts, context, knowledge, providers, usage, workspace
from sensei_core.context import packing
from sensei_core.knowledge import index
from sensei_core.providers.api import submit
from sensei_core.providers.native import NativeReport
assert Path(sensei_core.__file__).is_relative_to(sys.prefix)
assert callable(submit)
assert NativeReport("fixture", "unknown", "pending", True).to_dict()["action"] == "reconcile_original"
assert workspace.doctor_workspace()["dispatch_authority"] is False
assert artifacts.verify_snapshot(b"{}", grant={}, roots={})["status"] == "denied"
with privacy.PrivacySession() as task:
    assert task.sanitize({"contact": "fixture@example.org"})["contact"] != "fixture@example.org"
assert cli.main(["doctor", "--json"]) == 0
""",
        cwd=empty,
        env=env,
    )
    check(
        python,
        "-I",
        "-B",
        "-c",
        """
from importlib.resources import files
from sensei_core.contracts import negotiate, validate
vectors = files("sensei_core.contracts").joinpath("vectors")
for case, status in {
    "success": "ok", "refusal": "unsupported", "incomplete": "missing_evidence",
    "denied": "policy_denied", "tampered": "invalid",
}.items():
    assert validate(vectors.joinpath(case + ".json").read_bytes())["status"] == status
assert negotiate(1, required=["envelope.v1"])["status"] == "ok"
""",
        cwd=empty,
        env=env,
    )
    plan = json.loads(cli("config", "explain", "--json", "--settings", '{"budget_units": 5}'))
    if plan["effective"]["budget_units"] != 5:
        raise RuntimeError("CLI did not apply the supplied limit")
    check(
        python,
        "-I",
        "-B",
        "-c",
        """
from importlib.resources import files
from sensei_core.config import ConfigError, resolve
fixtures = files("sensei_core.config").joinpath("fixtures")
assert resolve(profile=fixtures / "profile.json").budget_units == 12
try:
    resolve(profile=fixtures / "profile.json", invocation={"endpoint_ref": "other"})
except ConfigError as exc:
    assert str(exc) == "endpoint_conflict"
else:
    raise AssertionError("Implicit credential transfer accepted")
try:
    resolve(project=fixtures / "denied-project.json")
except ConfigError:
    pass
else:
    raise AssertionError("Project route accepted")
""",
        cwd=empty,
        env=env,
    )
    check(
        python,
        "-I",
        "-B",
        "-c",
        """
from importlib.resources import files
from sensei_core.privacy import assess, cases, validate_report
assert len(cases()) == 23
assert len(cases(suite="challenge")) == 12
for name in ("report.schema.json", "policy.schema.json"):
    assert files("sensei_core.privacy").joinpath(name).is_file()
report = assess({"password": "synthetic"})
validate_report(report)
assert report["action"] == "mask"
""",
        cwd=empty,
        env=env,
    )
    check(
        python,
        "-I",
        "-B",
        "-c",
        """
from importlib.resources import files
from sensei_core.benchmark import CORPUS_DIGEST, run
assert files("sensei_core.benchmark").joinpath("report.schema.json").is_file()
report = run(split="all")
assert report["passed"] and len(report["cases"]) == 10
assert report["corpus_digest"] == CORPUS_DIGEST
""",
        cwd=empty,
        env=env,
    )
    if output_dir is not None:
        with (output_dir / wheel.name).open("xb") as destination:
            destination.write(wheel.read_bytes())
    print("Reproducible offline wheel and isolated CLI passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir", type=Path, help="Retain the tested wheel in an existing directory"
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temporary:
        smoke(Path(temporary).resolve(), args.output_dir)
