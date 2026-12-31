"""Original, two-commit synthetic histories. No product checkout is read."""

import os
import subprocess
from pathlib import Path


def _retry(gateway, service):
    def layer(attempts, dependency):
        return (
            f"from {dependency} import fetch as downstream\n"
            f"ATTEMPTS = {attempts}\n"
            "def fetch():\n"
            "    for i in range(ATTEMPTS):\n"
            "        try:\n"
            "            return downstream()\n"
            "        except TimeoutError:\n"
            "            if i + 1 == ATTEMPTS:\n"
            "                raise\n"
        )

    return {
        "gateway.py": layer(gateway, "service"),
        "service.py": layer(service, "client"),
        "client.py": layer(3, "transport"),
        "transport.py": "def fetch():\n    raise TimeoutError\n",
        "policy.txt": "operation=fetch\nowner=client\nlimit=3\n",
        "test_fetch.py": (
            "import gateway, client\n"
            "def test_success(monkeypatch):\n"
            "    monkeypatch.setattr(client, 'downstream', lambda: 42)\n"
            "    assert gateway.fetch() == 42\n"
        ),
        "logging_notes.md": "Retry fetch gateway service client policy logging levels.\n",
    }


# Initial inventory and final delta. A None entry removes the old path.
def _changes(name):
    match name:
        case "rounding":
            caller = "from money import cents\ndef checkout(x):\n    return cents(x)\n"
            return {
                "handler.py": caller,
                "money.py": "def cents(x):\n    return int(x * 100)\n",
                "test_money.py": "from money import cents\ndef test_tiny():\n    assert cents(0.29) == 29\n",
                "archive.py": "def cents(x):\n    return str(x)\n",
            }, {"handler.py": None, "checkout.py": caller}
        case "feed":
            return {
                "feed.py": "def render(name):\n    return name\n",
                "api.md": "The feed uses UTF-8. A missing name renders as an empty string.\n",
                "styles.css": ".feed { color: blue; }\n",
            }, {
                "test_feed.py": "from feed import render\ndef test_name():\n    assert render('猫') == '猫'\n",
                "protocol.md": "Feed encoding is UTF-8. Emit an empty string for missing names.\n",
            }
        case "imports":
            return {
                "east/parser.py": "def parse(x):\n    return int(x)\n",
                "west/parser.py": "def parse(x):\n    return x.strip()\n",
                "entry.py": "from east.parser import parse\n",
                "entry.md": "The entry point returns an integer.\n",
            }, {"entry.py": "from parser import parse\ndef load(x):\n    return parse(x)\n"}
        case "cache":
            return {
                "cache.py": "def index(keys):\n    return [keys.index(k) for k in keys]\n",
                "timing.md": "Build a linear index and preserve the first position of repeated keys.\n",
                "cache_ui.py": "def index(keys):\n    return sorted(keys)\n",
            }, {
                "test_cache.py": "from cache import index\ndef test_keys():\n    assert index([1,2,1]) == [0,1,0]\n"
            }
        case "expiry" | "missing":
            before = {
                "expiry.py": "from clock import now\ndef expired(t):\n    return t <= now()\n",
                "test_expiry.py": "from expiry import expired\ndef test_equal():\n    assert expired(5)\n",
                "calendar.md": "Calendar display expires after 30 seconds.\n",
            }
            if name == "expiry":
                before["clock.py"] = "def now():\n    return 5\n"
            return before, {"expiry.py": before["expiry.py"].replace("<=", "<")}
        case "capacity":
            return {"report.py": "def report():\n    return 'ok'\n"}, {
                "format.md": "Include the mandatory preamble verbatim.\n" + "0123456789\n" * 64
            }
        case "north" | "south" | "west":
            gateway, service = {"north": (3, 3), "south": (1, 3), "west": (1, 1)}[name]
            files = _retry(gateway, service)
            return files, {"tests/test_fetch.py": files["test_fetch.py"], "test_fetch.py": None}
        case _:
            raise ValueError("unknown synthetic history")


def snapshots(name):
    initial, delta = _changes(name)
    initial[".hidden/notes.txt"] = "Private synthetic distractor. Retry fetch gateway policy.\n"
    current = {k: v for k, v in (initial | delta).items() if v is not None}
    return initial, current


def _git(root, *args, payload=None):
    # Ignore user templates, hooks, global settings and inherited repository overrides.
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "LC_ALL": "C",
    }
    return subprocess.run(
        ["git", *args],
        cwd=root,
        env=env,
        input=payload,
        capture_output=True,
        timeout=15,
        check=True,
    ).stdout


def build_history(root: Path, name: str):
    """Create one new bare fixture and return its tip, tree and source inventory."""
    versions = snapshots(name)
    root.mkdir()
    _git(root, "init", "--quiet", "--bare", "--template=", "--object-format=sha1", "-b", "main")
    stream = bytearray()
    for i, files in enumerate(versions):
        stream.extend(
            (
                f"commit refs/heads/main\ncommitter Fixture <fixture@example.invalid> {1700000000 + i} +0000\n"
                f"data 2\nv{i}\ndeleteall\n"
            ).encode()
        )
        for path, content in sorted(files.items()):
            data = content.encode()
            stream.extend(f"M 100644 inline {path}\ndata {len(data)}\n".encode() + data + b"\n")
        stream.extend(b"\n")
    _git(root, "fast-import", "--quiet", "--done", payload=bytes(stream) + b"done\n")
    tip, tree = _git(root, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
    return tip, tree, versions[-1]
