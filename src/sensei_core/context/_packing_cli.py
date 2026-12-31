"""Bounded stdin interface for inspecting and checking local selections."""

import json
import sys

from . import packing

_MAX_STDIN = 393216


def _object(pairs):
    result = {}
    for key, value in pairs:
        packing.require(key not in result)
        result[key] = value
    return result


def _document(value, required=(), optional=()):
    packing.require(type(value) is dict)
    packing.require(set(required) <= value.keys() <= set(required) | set(optional))
    return value


def _values(value, convert):
    packing.require(type(value) is list)
    return tuple(convert(item) for item in value)


def _identity(value):
    return value


def _bytes(value):
    packing.require(value is None or type(value) is str)
    return None if value is None else value.encode("utf-8")


def _evidence(value):
    fields = _document(value, ("id",), ("body", "quality", "kind", "expected_sha256"))
    return packing.Evidence(
        fields["id"], _bytes(fields.get("body")), fields.get("quality", "verified"),
        fields.get("kind", "file"), fields.get("expected_sha256"),
    )


def _obligation(value):
    fields = _document(value, ("id", "evidence_ids"), ("kind", "required", "contradicted"))
    return packing.Obligation(
        fields["id"], _values(fields["evidence_ids"], _identity),
        fields.get("kind", "evidence"), fields.get("required", True),
        fields.get("contradicted", False),
    )


def _selection_ref(value):
    return packing.SelectionRef(**_document(value, ("id", "sha256", "kind")))


def _request(document):
    fields = _document(
        document,
        ("version", "stage", "evidence", "obligations", "permitted_ids", "ranked_ids", "limits"),
        ("data", "native_outcome", "route", "selected"),
    )
    packing.require(type(fields["version"]) is int and fields["version"] == 1)
    limits = _document(
        fields["limits"], ("raw_bytes", "per_item_bytes", "wire_bytes"),
        ("route_source_bytes", "route_wire_bytes", "route_input_tokens"),
    )
    data = _document(fields.get("data", {}), optional=("plan", "schemas", "diagnostics"))
    return packing.StageRequest(
        fields["stage"], _values(fields["evidence"], _evidence),
        _values(fields["obligations"], _obligation),
        _values(fields["permitted_ids"], _identity), _values(fields["ranked_ids"], _identity),
        packing.StageLimits(**limits),
        data=packing.StageData(**{key: _bytes(value) for key, value in data.items()}),
        native_outcome=fields.get("native_outcome", "continue"),
        route=fields.get("route"),
    )


def _run(args):
    try:
        data = sys.stdin.buffer.read(_MAX_STDIN + 1)
        packing.require(len(data) <= _MAX_STDIN)
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_object)
        request = _request(document)
        has_selection = "selected" in document
        if args.context_command == "validate" or (
            args.context_command == "explain" and has_selection
        ):
            packing.require(has_selection)
            result = packing.validate(request, _values(document["selected"], _selection_ref))
        else:
            packing.require(not has_selection)
            result = packing.select(request)
    except (OSError, ValueError, RecursionError):
        print('{"reason":"invalid_context_input"}', file=sys.stderr)
        return 2
    print(json.dumps(packing.explain(result), sort_keys=True))
    return int(result.state == "hold")


def add_cli(commands):
    context = commands.add_parser("context", help="Select and validate whole stage inputs")
    actions = context.add_subparsers(dest="context_command", required=True)
    for name, help_text in (
        ("select", "Pack permitted evidence in a provisional stage preview"),
        ("explain", "Explain selection, coverage and omissions"),
        ("validate", "Recheck explicit whole-item references locally"),
    ):
        action = actions.add_parser(name, help=help_text)
        action.add_argument("--json", required=True, action="store_true")
        action.set_defaults(handler=_run)
