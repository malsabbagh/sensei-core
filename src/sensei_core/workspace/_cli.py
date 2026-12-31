"""Argparse handlers for the two workspace v1 read commands."""

import json

from ..cli import SingleValue
from . import DEFAULT_MAX_AGE, inspect_workspace, verify_checkpoint
from ._v1 import PRODUCTS


def add_root_args(parser):
    parser.add_argument(
        "--sensei-dir", action=SingleValue, help="Workspace root. Overrides SENSEI_DIR."
    )
    parser.add_argument("--config", action=SingleValue, help="JSON config with optional workspace.root.")


def _common(parser, *, required):
    add_root_args(parser)
    parser.add_argument("--product", action=SingleValue, choices=PRODUCTS, required=required)
    parser.add_argument("--run-namespace", action=SingleValue, required=required)
    parser.add_argument("--subject-ref", action=SingleValue, help="Independently expected subject SHA-256.")
    parser.add_argument(
        "--native-identity", action=SingleValue, help="Independently expected native identity SHA-256."
    )
    parser.add_argument("--max-age-seconds", action=SingleValue, type=int)
    parser.add_argument("--json", action="store_true", help="Emit redacted JSON (the default).")


def _inspection_arguments(args):
    return {
        "root": args.sensei_dir,
        "config": args.config,
        "product": args.product,
        "run_namespace": args.run_namespace,
        "subject_ref": args.subject_ref,
        "native_identity": args.native_identity,
        "max_age_seconds": (
            DEFAULT_MAX_AGE if args.max_age_seconds is None else args.max_age_seconds
        ),
    }


def _emit(report):
    print(json.dumps(report, sort_keys=True))
    return report["exit_code"]


def _inspect(args):
    return _emit(inspect_workspace(**_inspection_arguments(args)))


def _verify(args):
    grants = []
    for value in args.trust_producer:
        producer, _, run_id = value.partition("=")
        grants.append((producer, run_id))
    return _emit(verify_checkpoint(
        **_inspection_arguments(args),
        checkpoint=args.checkpoint,
        stage_id=args.stage_id,
        revision=args.revision,
        trusted_producers=grants,
    ))


def register(commands):
    ws = commands.add_parser("workspace", help="Inspect the read-only workspace v1 layout")
    inspect = ws.add_subparsers(required=True).add_parser(
        "inspect", help="Inspect workspace or selected run health"
    )
    _common(inspect, required=False)
    inspect.set_defaults(handler=_inspect)

    cp = commands.add_parser("checkpoint", help="Check an immutable checkpoint export")
    verify = cp.add_subparsers(required=True).add_parser(
        "verify", help="Check checkpoint binding, freshness, and artifact bytes"
    )
    _common(verify, required=True)
    verify.add_argument(
        "--checkpoint", action=SingleValue, required=True, help="Basename ending in .checkpoint.json."
    )
    verify.add_argument("--stage-id", action=SingleValue, required=True, help="Expected native stage ID.")
    verify.add_argument("--revision", action=SingleValue, type=int, help="Expected native stage revision.")
    verify.add_argument(
        "--trust-producer",
        action="append",
        default=[],
        metavar="PRODUCT=RUN_ID",
        help="Explicitly accepted identity for foreign artifact references. May repeat.",
    )
    verify.set_defaults(handler=_verify)
