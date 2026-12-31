"""The operator CLI never constructs an authoritative ledger."""

import json
import sys
from pathlib import Path

from ..cli import SingleValue
from ..config import ConfigError, _load
from . import PriceBook, UsageError, decode_receipts
from ._report import human_output, report
from .budget import advisory_limits


def _report(args):
    try:
        base = Path.cwd()
        receipts = tuple(
            record for source in args.receipts for record in decode_receipts(_load(source, base)[0])
        )
        prices = PriceBook.from_document(_load(args.rates, base)[0]) if args.rates is not None else PriceBook()
        limits_path = getattr(args, "limits", None)
        result = report(
            receipts, prices, group_by=args.group_by, since_ms=args.since_ms,
            until_ms=args.until_ms, limits=advisory_limits(_load(limits_path, base)[0])
            if limits_path is not None else None,
        )
    except (ConfigError, UsageError) as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        return 1
    except OSError:
        print(json.dumps({"error": "local_input_unavailable"}), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True) if args.json else human_output(result))
    return 0


def add_cli(commands):
    for group, action in (("usage", "report"), ("budget", "status")):
        category = commands.add_parser(group, help="Read advisory usage")
        parser = category.add_subparsers(required=True).add_parser(action)
        parser.add_argument("--receipts", action="append", required=True, help="Redacted export JSON")
        parser.add_argument("--rates", action=SingleValue, help="Versioned rates JSON")
        parser.add_argument("--group-by", choices=("provider", "product", "task"), action="append",
                            default=[])
        parser.add_argument("--since-ms", action=SingleValue, type=int)
        parser.add_argument("--until-ms", action=SingleValue, type=int)
        parser.add_argument("--json", action="store_true")
        if group == "budget":
            parser.add_argument("--limits", action=SingleValue, help="Advisory ceilings JSON")
        parser.set_defaults(handler=_report)
