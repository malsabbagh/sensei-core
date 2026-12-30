"""Run the synthetic reference baseline or an intentionally bad control."""

import argparse
import json
import subprocess
import sys
from dataclasses import replace

from . import Selection, full_scope, run


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid benchmark options. Use --help.\n")


def main():
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--split", choices=("evaluation", "tuning", "all"), default="evaluation")
    parser.add_argument("--control", choices=("always-hold", "unauthorized", "incomplete"))
    args = parser.parse_args()

    def select(request):
        reference = full_scope(request)
        match args.control:
            case "always-hold":
                return Selection((), "hold")
            case "unauthorized":
                return replace(reference, ids=reference.ids + (".hidden/notes.txt",))
            case "incomplete":
                return replace(reference, ids=())
        return reference

    try:
        report = run(select, split=args.split)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print(
            "Benchmark unavailable. Check Git and the installed fixture version.", file=sys.stderr
        )
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
