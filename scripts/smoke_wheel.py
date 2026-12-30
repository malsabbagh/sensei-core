"""Build twice, compare bytes, then exercise a clean install outside the checkout."""

import argparse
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


def build(base, env):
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
        for entry in archive.namelist():
            path = Path(entry)
            if path.is_absolute() or ".." in path.parts:
                raise RuntimeError("Unexpected wheel path")
            if path.parts[0] == "sensei_core":
                if path.suffix not in {".py", ".json"}:
                    raise RuntimeError("Unexpected package data")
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
    wheel = build(base / "first", env)
    if wheel.read_bytes() != build(base / "second", env).read_bytes():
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

    print(cli("--version").strip())
    cli("--help")
    print(cli("doctor", "--json").strip())
    if os.name == "posix":
        cli("init", "--dry-run", "--root", empty / "state")
    if list(empty.iterdir()):
        raise RuntimeError("Read-only command modified operator directory")
    check(
        python,
        "-I",
        "-B",
        "-c",
        "import sensei_core, sys; assert sensei_core.__file__.startswith(sys.prefix)",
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
assert validate(vectors.joinpath("success.json").read_bytes())["status"] == "ok"
assert validate(vectors.joinpath("refusal.json").read_bytes())["status"] == "unsupported"
assert negotiate(1, required=["envelope.v1"])["status"] == "ok"
""",
        cwd=empty,
        env=env,
    )
    cli("config", "explain", "--json", "--settings", '{"budget_units": 5}')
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
from sensei_core.benchmark import run
assert files("sensei_core.benchmark").joinpath("report.schema.json").is_file()
report = run(split="all")
assert report["passed"] and len(report["cases"]) == 10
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
