"""Bounded stdin only, with fixed failure diagnostics."""

import json
import sys

from . import PrivacyError
from .session import PrivacySession

MAX_INPUT_BYTES = 6 * 65536


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PrivacyError("invalid_json")
        result[key] = value
    return result


def decode_json(data: bytes):
    if type(data) is not bytes or len(data) > MAX_INPUT_BYTES:
        raise PrivacyError("input_capacity")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError):
        pass
    raise PrivacyError("invalid_json")


def run(args):
    try:
        data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    except OSError:
        data = None
    if data is None:
        print('{"reason":"stdin_unavailable","count":1}', file=sys.stderr)
        return 2
    try:
        if len(data) > MAX_INPUT_BYTES:
            raise PrivacyError("input_capacity")
        value = decode_json(data) if args.input_format == "json" else data.decode("utf-8")
    except (PrivacyError, UnicodeError):
        print('{"reason":"invalid_stdin","count":1}', file=sys.stderr)
        return 2
    try:
        with PrivacySession() as session:
            if args.privacy_command == "scan":
                result = session.scan(value)
                status = int(result["action"] == "block")
            else:
                result = session.sanitize(value)
                status = 0
            output = json.dumps(result, ensure_ascii=True, allow_nan=False)
    except PrivacyError as exc:
        print(json.dumps({"reason": str(exc), "count": 1}), file=sys.stderr)
        return 1
    print(output)
    return status
