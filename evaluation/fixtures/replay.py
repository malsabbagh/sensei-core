"""Inspect the commit chain and permitted scope of a temporary synthetic history."""

import argparse
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from sensei_core.benchmark import CORPUS_DIGEST, _corpus
from sensei_core.benchmark.histories import _git, build_history


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", help="one fixture name from tasks.json")
    args = parser.parse_args()
    try:
        tasks, _ = _corpus()
    except (ValueError, OSError):
        parser.error("invalid fixture corpus")
    if args.case not in tasks:
        parser.error("unknown fixture")
    spec = tasks[args.case]
    try:
        with TemporaryDirectory(prefix="sensei-k0-inspect-") as temp:
            root = Path(temp) / args.case
            tip, tree, _ = build_history(root, args.case)
            if (tip, tree) != (spec["revision"], spec["tree"]):
                parser.error("fixture identity mismatch")
            chain = _git(root, "rev-list", "--reverse", "HEAD").decode().splitlines()
            print(
                json.dumps(
                    {
                        "commits": chain,
                        "tree": tree,
                        "scope": spec["scope"],
                        "corpus_digest": CORPUS_DIGEST,
                    }
                )
            )
    except (OSError, subprocess.SubprocessError):
        parser.error("cannot build history with local Git")


if __name__ == "__main__":
    main()
