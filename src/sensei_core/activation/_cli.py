"""CLI commands for `sensei-core activation` (EN-01, EN-02, EN-03)."""

from __future__ import annotations

import json
import sys

from .contract import (
    CLI_FLAGS,
    MIGRATION_TABLE,
    MODES,
    PRODUCT_EXIT_MAPPINGS,
    PRODUCTS,
    ROUTE_CLASSES,
    ActivationRequest,
    describe_core_build,
)
from .diagnostics import explain_activation, format_explanation_human
from .profile import ActivationError, resolve_activation
from .vectors import conformance_fixture_digests, verify_conformance_vectors


def _build_request(args) -> ActivationRequest:
    return ActivationRequest(
        product=args.product,
        workflow=args.workflow,
        route_class=args.route_class,
        requested_mode=args.core_mode,
        profile_path=args.core_profile,
        required_capabilities=tuple(args.require or ()),
        admitted_mode=args.admitted_mode,
        grant_state=args.grant_state,
        source_state=args.source_state,
        destination_state=args.destination_state,
        budget_state=args.budget_state,
        cache_decision=args.cache_decision,
        coverage=args.coverage,
        expected_capability_digest=args.expected_capability_digest,
    )


def _cmd_resolve(args) -> int:
    request = _build_request(args)
    try:
        resolution = resolve_activation(request)
    except ActivationError as exc:
        payload = {
            "status": exc.status,
            "reason_code": exc.reason_code,
            "affected_field": exc.field,
            "remediation": exc.remediation,
            "exit_code": exc.exit_code,
            "authorization_granted": False,
            "effects_occurred": False,
        }
        if args.json:
            print(json.dumps(payload, sort_keys=True), file=sys.stderr)
        else:
            print(f"{exc.status}: {exc.reason_code} ({exc.remediation})", file=sys.stderr)
        return exc.exit_code

    public = resolution.public_dict()
    if args.json:
        print(json.dumps(public, sort_keys=True))
    else:
        print(
            f"{public['product']}:{public['workflow']} "
            f"mode={public['effective_mode']} status={public['status']} "
            f"reason={public['reason_code']}"
        )
    return resolution.exit_code


def _cmd_explain(args) -> int:
    request = _build_request(args)
    doc = explain_activation(request)
    if args.json:
        print(json.dumps(doc, sort_keys=True))
    else:
        print(format_explanation_human(doc), end="")
    return int(doc["exit_code"])


def _cmd_capabilities(args) -> int:
    build = describe_core_build()
    payload = {
        "build": build.to_dict(),
        "cli_flags": CLI_FLAGS,
        "product_exit_mappings": PRODUCT_EXIT_MAPPINGS,
        "migration_table": list(MIGRATION_TABLE),
        "vector_digests": conformance_fixture_digests(),
    }
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    else:
        print(
            f"sensei-core {build.version} capability_digest={build.capability_digest} "
            f"hooks_verified={str(build.hooks_verified).lower()} "
            f"capabilities={len(build.capabilities)}"
        )
    return 0 if build.hooks_verified else 1


def _cmd_vectors(args) -> int:
    report = verify_conformance_vectors()
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        status = "PASS" if report["passed"] else "FAIL"
        print(
            f"vectors: {status} ({report['passed_cases']}/{report['total_cases']}) "
            f"bundle_digest={report['digests']['bundle']}"
        )
    return 0 if report["passed"] else 1


def _add_common_args(parser, SingleValue) -> None:
    parser.add_argument("--product", action=SingleValue, required=True, choices=PRODUCTS)
    parser.add_argument("--workflow", action=SingleValue, required=True)
    parser.add_argument(
        "--route-class", action=SingleValue, default="offline", choices=ROUTE_CLASSES
    )
    parser.add_argument(
        "--core-profile", action=SingleValue, default=None, help="Explicit activation profile JSON"
    )
    parser.add_argument(
        "--core-mode",
        action=SingleValue,
        default=None,
        choices=MODES,
        help="Per-invocation activation mode override",
    )
    parser.add_argument("--require", action="append", default=[], metavar="CAPABILITY")
    parser.add_argument("--admitted-mode", action=SingleValue, default=None, choices=MODES)
    parser.add_argument(
        "--grant-state",
        action=SingleValue,
        default="unspecified",
        choices=("unspecified", "valid", "stale", "revoked", "narrowed"),
    )
    parser.add_argument(
        "--source-state",
        action=SingleValue,
        default="unspecified",
        choices=("unspecified", "verified", "stale", "incomplete"),
    )
    parser.add_argument(
        "--destination-state",
        action=SingleValue,
        default="unspecified",
        choices=("unspecified", "verified", "unverified", "unsupported"),
    )
    parser.add_argument(
        "--budget-state",
        action=SingleValue,
        default="unspecified",
        choices=("unspecified", "sufficient", "insufficient", "zero", "unknown"),
    )
    parser.add_argument(
        "--cache-decision",
        action=SingleValue,
        default="none",
        choices=("none", "cold", "warm", "incremental", "no_cache", "revoked", "stale", "partial", "unsupported"),
    )
    parser.add_argument(
        "--coverage",
        action=SingleValue,
        default="unknown",
        choices=("unknown", "complete", "incomplete"),
    )
    parser.add_argument("--expected-capability-digest", action=SingleValue, default=None)
    parser.add_argument("--json", action="store_true", help="Emit canonical JSON")


def add_cli(commands) -> None:
    from ..cli import SingleValue

    activation = commands.add_parser(
        "activation", help="Resolve and explain sensei.activation/1 profiles and readiness"
    )
    sub = activation.add_subparsers(required=True)

    resolve_p = sub.add_parser("resolve", help="Resolve activation mode and operator limits")
    _add_common_args(resolve_p, SingleValue)
    resolve_p.set_defaults(handler=_cmd_resolve)

    explain_p = sub.add_parser(
        "explain", help="Explain workflow readiness and refusal reasons without side effects"
    )
    _add_common_args(explain_p, SingleValue)
    explain_p.add_argument(
        "--core-explain", action="store_true", help="Explicit parity flag for product CLIs"
    )
    explain_p.set_defaults(handler=_cmd_explain)

    caps_p = sub.add_parser("capabilities", help="Report live Core capabilities and digest")
    caps_p.add_argument("--json", action="store_true", help="Emit canonical JSON")
    caps_p.set_defaults(handler=_cmd_capabilities)

    vec_p = sub.add_parser("vectors", help="Verify packaged four-product conformance vectors")
    vec_p.add_argument("--json", action="store_true", help="Emit canonical JSON")
    vec_p.set_defaults(handler=_cmd_vectors)
