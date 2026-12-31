"""Independent, minimized knowledge exchange. This module never grants access."""

from copy import deepcopy

from .source import attest
from .storage import publish
from .wire import (
    BINDINGS,
    MAX_FACTS,
    SCHEMA,
    SnapshotError,
    canonical,
    check,
    check_claim,
    decode,
    grants,
    identity,
    validate,
)


def _screen(record):
    # Check each closed row independently so even a large projection stays within
    # the private policy scanner's per-packet bounds. Never store a substitution
    # that could change the meaning of a fact, grant or immutable identifier.
    from ..privacy import PrivacyError, require_clean

    try:
        require_clean({k: v for k, v in record.items() if k != "facts"})
        for row in record["facts"]:
            require_clean(row)
    except PrivacyError:
        raise SnapshotError("denied") from None


def _check_record(record, grant, roots):
    validate(record, grant)
    _screen(record)
    attest(record, roots, building=False)


def create_snapshot(*, grant, roots, facts, omissions=0):
    """Bind host-supplied observations to source. No semantic or permission claim."""
    try:
        paths = grants(grant, reader=False)
        check(type(facts) in (list, tuple) and len(facts) <= MAX_FACTS)
        check(type(omissions) is int and 0 <= omissions <= 1_000_000)
        record = {key: deepcopy(grant[key]) for key in BINDINGS}
        record.update(
            schema=SCHEMA,
            coverage="incomplete" if omissions else "complete",
            omissions=omissions,
            redaction="passed",
            facts=deepcopy(list(facts)),
        )
        for row in record["facts"]:
            check_claim(row, paths, signed=False)
        _screen(record)
        attest(record, roots, building=True)
        for fact in record["facts"]:
            fact["id"] = identity(fact, "id")
        record["facts"].sort(key=lambda f: f["id"])
        record["digest"] = identity(record)
        validate(record, {**grant, "snapshot_digest": record["digest"]})
        _screen(record)
        return record
    except SnapshotError:
        raise
    except (ValueError, OSError, TypeError, OverflowError, RecursionError):
        raise SnapshotError("invalid") from None


def verify_snapshot(raw: bytes, *, grant: dict, roots: dict) -> dict:
    """Read-only proof of identity and current access. Return redacted status."""
    try:
        record = decode(raw)
        _check_record(record, grant, roots)
    except SnapshotError as exc:
        return {"status": str(exc)}
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        return {"status": "invalid"}
    return {
        "status": "verified" if record["coverage"] == "complete" else "incomplete",
        "digest": record["digest"],
        "facts": len(record["facts"]),
        "omissions": record["omissions"],
    }


def export_snapshot(directory, record, *, grant, roots):
    """Atomically publish precisely the bytes verified under the caller's grant."""
    try:
        raw = canonical(record)
    except (ValueError, TypeError, RecursionError):
        raise SnapshotError("invalid") from None
    result = verify_snapshot(raw, grant=grant, roots=roots)
    # "incomplete" can also denote a source limit without a verified binding.
    check("digest" in result, result["status"])
    return publish(directory, result["digest"], raw)


__all__ = ["SnapshotError", "create_snapshot", "export_snapshot", "verify_snapshot"]
