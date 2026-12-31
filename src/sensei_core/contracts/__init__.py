"""Offline negotiation and integrity checks. These functions never grant access."""

import hashlib
import json
import os
import re
import stat
import sys
from functools import cache
from importlib.resources import files

MAX_BYTES = 65_536
SUPPORTED = frozenset({"envelope.v1", "knowledge.v1"})


@cache
def _schema():
    resource = files(__package__).joinpath("envelope-v1.schema.json")
    return json.loads(resource.read_text(encoding="utf-8"))


def _matches(value, spec):
    """Check only the fixed, closed shapes used in the packaged v1 schema."""
    if "$ref" in spec:
        return _matches(value, _schema()["$defs"][spec["$ref"].removeprefix("#/$defs/")])
    if "enum" in spec:
        return value in spec["enum"]
    kind = spec["type"]
    if kind == "object":
        fields = spec["properties"]
        return (
            isinstance(value, dict)
            and value.keys() == fields.keys()
            and all(_matches(value[k], field) for k, field in fields.items())
        )
    if kind == "array":
        return (
            isinstance(value, list)
            and spec["minItems"] <= len(value) <= spec["maxItems"]
            and all(_matches(item, spec["items"]) for item in value)
            and (not spec.get("uniqueItems") or len(set(value)) == len(value))
        )
    if kind == "string":
        return isinstance(value, str) and bool(re.fullmatch(spec["pattern"], value))
    if kind == "integer" and type(value) is int:
        if "const" in spec:
            return value == spec["const"]
        return spec["minimum"] <= value <= spec["maximum"]
    return False


def _result(status, reason):
    return {"status": status, "reason": reason}


def _major_error(major):
    if type(major) is not int or not 1 <= major <= 65_535:
        return _result("invalid", "major")
    if major != 1:
        return _result("unsupported", "major")
    return None


def negotiate(major, *, required, optional=()):
    """Intersect a peer's explicit feature lists with this reader's capabilities."""
    feature_spec = _schema()["$defs"]["features"]
    for names in (required, optional):
        if not isinstance(names, (tuple, list)) or len(names) > feature_spec["maxItems"]:
            return _result("invalid", "features")
        if not _matches(list(names), feature_spec):
            return _result("invalid", "features")
    if set(required).intersection(optional):
        return _result("invalid", "features")
    if error := _major_error(major):
        return error
    if not SUPPORTED.issuperset(required):
        return _result("unsupported", "required_feature")
    return {
        "status": "ok",
        "enabled": sorted(SUPPORTED.intersection((*required, *optional))),
        "unavailable_optional": len(set(optional) - SUPPORTED),
    }


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate member")
    return obj


def _reject_number(_):
    raise ValueError("integer required")


def _digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _ordered_unique(values):
    return values == sorted(set(values))


def validate(raw, *, require=()):
    """Validate one UTF-8 record, preserving duplicate detection at the wire boundary."""
    if not isinstance(raw, (bytes, str)):
        return _result("invalid", "encoding")
    if len(raw) > MAX_BYTES:
        return _result("invalid", "size")
    try:
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
            if len(raw) > MAX_BYTES:
                return _result("invalid", "size")
        obj = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_object,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
    except (ValueError, RecursionError):
        return _result("invalid", "encoding")
    if not isinstance(obj, dict) or not isinstance(obj.get("version"), dict):
        return _result("invalid", "version")
    major = obj["version"].get("major")
    # Do not impose the v1 shape on a future major. Reader preferences
    # cannot change the classification of a malformed v1 record.
    if error := _major_error(major):
        return error
    if not _matches(obj, _schema()):
        return _result("invalid", "shape")

    features = obj["features"]
    if not all(
        _ordered_unique(sequence)
        for sequence in (
            features["required"],
            features["optional"],
            [tree["role"] for tree in obj["repository"]["trees"]],
            [item["id"] for item in obj["payload"]["items"]],
        )
    ):
        return _result("invalid", "ordering")
    agreement = negotiate(major, **features)
    if agreement["status"] != "ok":
        return agreement
    if "envelope.v1" not in features["required"]:
        return _result("unsupported", "missing_base_feature")
    identity = obj.pop("identity")
    if obj["content_digest"] != _digest(obj["payload"]) or identity != _digest(obj):
        return _result("invalid", "integrity")
    reader = negotiate(major, required=require)
    if reader["status"] != "ok":
        return reader
    if not set(require).issubset(agreement["enabled"]):
        return _result("unsupported", "missing_required_feature")
    if obj["policy"]["decision"] == "deny" or obj["redaction"] == "blocked":
        return _result("policy_denied", "restricted")
    if obj["redaction"] != "passed" or obj["coverage"] != "complete" or not obj["payload"]["items"]:
        return _result("missing_evidence", "incomplete")
    return {**agreement, "identity": identity}


def _open_record(path, flags):
    # Never wait for a named pipe to acquire a writer. Streams must use stdin.
    fd = os.open(path, flags | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("regular file required")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _run(args):
    try:
        if args.file == "-":
            raw = sys.stdin.buffer.read(MAX_BYTES + 1)
        else:
            with open(args.file, "rb", opener=_open_record) as stream:
                raw = stream.read(MAX_BYTES + 1)
    except (OSError, ValueError):
        result = _result("invalid", "unreadable")
    else:
        result = validate(raw, require=args.require)
    print(json.dumps(result, sort_keys=True) if args.json else result["status"])
    return int(result["status"] != "ok")


def add_cli(subparsers):
    parser = subparsers.add_parser("validate", help="check an offline Core envelope")
    parser.add_argument("file", metavar="FILE", help="one UTF-8 JSON file, or - for stdin")
    parser.add_argument("--require", action="append", default=[], metavar="FEATURE")
    parser.add_argument("--json", action="store_true", help="print a structured result")
    parser.set_defaults(handler=_run)
