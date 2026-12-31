"""Canonical, bounded facts. Hosts supply trust and allowed source separately."""

import hashlib
import json
import re

MAX_BYTES = 1 << 20
MAX_FACTS = 2048
SCHEMA = "sensei.knowledge/1"
BINDINGS = {"producer", "extractor", "scope_digest", "policy_digest", "repositories"}
CLAIM = {"repo", "path", "start", "end", "kind", "subject", "target", "origin", "confidence"}
FACT = CLAIM | {"blob", "evidence_digest", "id"}
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_OID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_HEX = re.compile(r"[0-9a-f]{64}")
_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,127}")
_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")


class SnapshotError(ValueError):
    """A fixed, safe status code."""


def check(ok, status="invalid"):
    if not ok:
        raise SnapshotError(status)


def canonical(data):
    return json.dumps(
        data, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("ascii")


def identity(data, field="digest"):
    return hashlib.sha256(canonical({k: v for k, v in data.items() if k != field})).hexdigest()


def _unique(pairs):
    fields = dict(pairs)
    check(len(fields) == len(pairs))
    return fields


def _no_float(_):
    raise SnapshotError("invalid")


def decode(raw):
    check(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES)
    try:
        obj = json.loads(
            raw.decode("utf8"),
            object_pairs_hook=_unique,
            parse_float=_no_float,
            parse_constant=_no_float,
        )
    except (ValueError, RecursionError):
        raise SnapshotError("invalid") from None
    check(type(obj) is dict)
    return obj


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def path_allowed(path):
    return (
        type(path) is str
        and 0 < len(path) <= 512
        and all(_COMPONENT.fullmatch(part) for part in path.split("/"))
    )


def _pins(record):
    check(_matches(_ID, record["producer"]) and _matches(_ID, record["extractor"]))
    check(_matches(_HEX, record["scope_digest"]) and _matches(_HEX, record["policy_digest"]))
    pins = record["repositories"]
    check(type(pins) is list and 1 <= len(pins) <= 16)
    previous = ""
    for pin in pins:
        check(type(pin) is dict and pin.keys() == {"id", "commit", "tree"})
        check(_matches(_ID, pin["id"]) and pin["id"] > previous)
        check(
            _matches(_OID, pin["commit"])
            and _matches(_OID, pin["tree"])
            and len(pin["tree"]) == len(pin["commit"])
        )
        previous = pin["id"]


def grants(grant, *, reader):
    keys = BINDINGS | {"paths"}
    if reader:
        keys.add("snapshot_digest")
    check(type(grant) is dict and grant.keys() == keys, "denied")
    _pins(grant)
    if reader:
        check(_matches(_HEX, grant["snapshot_digest"]), "denied")
    paths = grant["paths"]
    check(
        type(paths) is dict and paths.keys() == {p["id"] for p in grant["repositories"]}, "denied"
    )
    result = {}
    for repo, allowed in paths.items():
        check(
            type(allowed) is list
            and len(allowed) <= MAX_FACTS
            and all(path_allowed(p) for p in allowed),
            "denied",
        )
        check(len(set(allowed)) == len(allowed), "denied")
        result[repo] = frozenset(allowed)
    return result


def check_claim(fact, paths, *, signed):
    check(type(fact) is dict and fact.keys() == (FACT if signed else CLAIM))
    check(_matches(_ID, fact["repo"]) and path_allowed(fact["path"]))
    check(fact["path"] in paths.get(fact["repo"], ()), "denied")
    check(
        type(fact["start"]) is int
        and type(fact["end"]) is int
        and 1 <= fact["start"] <= fact["end"] <= 10_000_000
    )
    check(
        _matches(_SYMBOL, fact["subject"])
        and (fact["target"] == "" or _matches(_SYMBOL, fact["target"]))
    )
    kind = fact["kind"]
    check(kind in ("symbol", "call", "import", "test", "rule", "hint"))
    expected = (
        ("generated", "advisory")
        if kind == "hint"
        else ("declared" if kind == "rule" else "observed", "exact")
    )
    check((fact["origin"], fact["confidence"]) == expected)
    if signed:
        check(_matches(_OID, fact["blob"]) and _matches(_HEX, fact["evidence_digest"]))
        check(fact["id"] == identity(fact, "id"))


def validate(record, grant):
    paths = grants(grant, reader=True)
    check(record.get("schema") == SCHEMA, "incompatible")
    check(
        record.keys()
        == BINDINGS | {"schema", "coverage", "redaction", "omissions", "facts", "digest"}
    )
    _pins(record)
    check(record["redaction"] == "passed", "denied")
    check(record["extractor"] == grant["extractor"], "incompatible")
    for k in ("producer", "policy_digest", "scope_digest"):
        check(record[k] == grant[k], "denied")
    check(record["repositories"] == grant["repositories"], "stale")
    facts = record["facts"]
    check(type(facts) is list and len(facts) <= MAX_FACTS)
    n = record["omissions"]
    check(type(n) is int and 0 <= n <= 1_000_000)
    check(record["coverage"] == ("incomplete" if n else "complete") and (n or facts))
    previous = ""
    for fact in facts:
        check_claim(fact, paths, signed=True)
        check(fact["id"] > previous)
        previous = fact["id"]
    check(record["digest"] == identity(record))
    check(record["digest"] == grant["snapshot_digest"], "stale")
    check(len(canonical(record)) <= MAX_BYTES)
