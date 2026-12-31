"""Recheck the consumer's pins, independent of extractor and working-copy state."""

import hashlib
import os
import subprocess
from pathlib import Path

from .wire import SnapshotError, check

MAX_BLOB = 1 << 20
MAX_SOURCE = 16 << 20


def _git(root, *args):
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_LITERAL_PATHSPECS": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_TERMINAL_PROMPT": "0",
    }
    try:
        return subprocess.run(
            ["git", "-C", root, *args],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=True,
        ).stdout
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SnapshotError("stale") from None


def _check_root(root, pin):
    check(isinstance(root, (str, os.PathLike)), "denied")
    root = Path(root)
    check(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(), "denied")
    # Reject implicit discovery of a repository in an ancestor.
    check(
        (root / ".git").exists() or ((root / "HEAD").is_file() and (root / "objects").is_dir()),
        "denied",
    )
    check(_git(root, "cat-file", "-t", pin["commit"]) == b"commit\n", "stale")
    check(
        _git(root, "rev-parse", "--verify", pin["commit"] + "^{tree}").strip()
        == pin["tree"].encode(),
        "stale",
    )
    return root


def attest(record, roots, *, building):
    """Check each permitted regular blob once. Never read source from the checkout."""
    check(
        type(roots) is dict and roots.keys() == {p["id"] for p in record["repositories"]}, "denied"
    )
    repos = {p["id"]: (_check_root(roots[p["id"]], p), p["tree"]) for p in record["repositories"]}
    inventory = {}
    remaining = MAX_SOURCE
    for fact in record["facts"]:
        rid, path = fact["repo"], fact["path"]
        key = (rid, path)
        if key not in inventory:
            root, tree = repos[rid]
            raw = _git(root, "ls-tree", "-z", tree, "--", path)
            meta, _, actual = raw.partition(b"\t")
            check(actual == path.encode() + b"\0" and len(meta.split()) == 3, "stale")
            mode, kind, oid = meta.split()
            check(mode in (b"100644", b"100755") and kind == b"blob", "denied")
            blob = oid.decode("ascii")
            size_output = _git(root, "cat-file", "-s", blob)
            try:
                size = int(size_output)
            except ValueError:
                raise SnapshotError("stale") from None
            check(0 < size <= min(remaining, MAX_BLOB), "incomplete")
            data = _git(root, "cat-file", "blob", blob)
            check(len(data) == size and b"\0" not in data, "invalid")
            remaining -= size
            lines = len(data.decode("utf8").splitlines())
            inventory[key] = (blob, hashlib.sha256(data).hexdigest(), lines)
        oid, digest, lines = inventory[key]
        check(fact["end"] <= lines, "invalid")
        if building:
            fact.update(blob=oid, evidence_digest=digest)
        else:
            check(fact["blob"] == oid and fact["evidence_digest"] == digest, "stale")
