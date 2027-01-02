"""Run the synthetic retry pilot or compose supplied offline integration evidence."""

import argparse
import json
import sys

from .contract import DISTRIBUTIONS, PRODUCTS, EvidenceError
from .matrix import evaluate, read_document


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid integration arguments. See --help.\n")


def _paths(values, names):
    result = {}
    for value in values:
        name, sep, path = value.partition("=")
        if not sep or name not in names or not path or name in result:
            raise EvidenceError("invalid_local_input")
        result[name] = path
    return result


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--fixture", action="store_true", help="Run the deterministic fixture only.")
    source.add_argument("--evidence", help="Read a local integration-input/1 JSON document.")
    parser.add_argument("--wheel", action="append", default=[], metavar="PRODUCT=PATH")
    parser.add_argument("--proof", action="append", default=[], metavar="PRODUCT=PATH")
    args = parser.parse_args(argv)
    if args.fixture and (args.wheel or args.proof):
        parser.error("fixture mode cannot ingest installed evidence")
    try:
        if args.fixture:
            from .fixture import run_fixture

            document = run_fixture()
            report = evaluate(document, fixture=True)
        else:
            document = read_document(args.evidence)
            report = evaluate(
                document,
                wheels=_paths(args.wheel, DISTRIBUTIONS),
                proofs=_paths(args.proof, PRODUCTS),
                evidence_path=args.evidence,
            )
    except EvidenceError as error:
        print(json.dumps({"status": "invalid", "reason": str(error)}), file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    if args.fixture:
        return 0 if report["decision"] == "fixture_only" else 1
    return 0 if report["decision"] == "eligible_for_offline_opt_in" else 3


if __name__ == "__main__":
    raise SystemExit(main())
