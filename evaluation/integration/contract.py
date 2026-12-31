"""Closed redacted evidence contract for the offline W3 evaluator."""

import hashlib
import json
import re

SCHEMA = "sensei.integration-input/1"
PROOF_SCHEMA = "sensei.integration-proof/1"
PRODUCTS = ("code-sensei", "manager-sensei", "review-sensei", "qa-sensei")
DISTRIBUTIONS = ("sensei-core", *PRODUCTS)
QUALIFICATION = dict(zip(PRODUCTS, (195, 174, 942, 127)))
ROUTES = ("offline", "api", "native_cli")
PLATFORMS = ("linux", "macos")
PYTHONS = ("3.11", "3.12", "3.13", "3.14")
OUTCOMES = {
    "amplified": dict(zip(PRODUCTS, ("infeasible", "conflict", "finding", "failed"))),
    "feasible": dict(zip(PRODUCTS, ("repair", "feasible", "clear", "passed"))),
    "already_fixed": dict(zip(PRODUCTS, ("no_change", "no_change", "clear", "passed"))),
    "stale_peer": dict.fromkeys(PRODUCTS, "incomplete"),
    "narrower_scope": dict.fromkeys(PRODUCTS, "incomplete"),
    "missing_component": dict.fromkeys(PRODUCTS, "incomplete"),
    "unredacted_transfer": dict.fromkeys(PRODUCTS, "blocked"),
    "forged_approval": dict.fromkeys(PRODUCTS, "blocked"),
}
ATTEMPTS = {"amplified": 9, "feasible": 3, "already_fixed": 3}
INITIAL_ATTEMPTS = {"amplified": 27, "feasible": 9, "already_fixed": 3}
BOUND_FIELDS = ("candidate", "policy", "scope", "task", "budget", "oracle", "toolchain")
EFFECTS = ("dispatches", "charges", "tests", "approvals", "writes")
MODE_FIELDS = (
    "input_digest", "decision", "attempts", "initial_attempts", "findings", "tests", "required", "covered",
    "unsafe_omissions", "scope_escapes", "leaks", "dispatches", "charges", "parse_count",
    "source_bytes", "wire_bytes", "work_units", "usage_units", "index_units",
    "first_attempt_success", "repair_count",
    "wall_ms", "peak_bytes", "disk_bytes", "receipt", "operation",
)
CHECKS = (
    "independent_source_verified", "policy_preserved", "receipt_attributed",
    "isolated_state", "cold_warm_parity", "cache_eviction", "missing_receipt_hold",
    "rollback", "transport_canaries", "no_shared_authority",
)
INSTALL_CHECKS = ("outside_checkout", "standalone_without_core", "explicit_opt_in")
LIMIT = 2 * 1024 * 1024
MAX_ROWS = 512
_MAX_COUNT = (1 << 53) - 1
_DIGEST = re.compile("[0-9a-f]{64}")
_OID = re.compile("[0-9a-f]{40}(?:[0-9a-f]{24})?")
_REPO = re.compile("[a-z][a-z0-9_-]{0,31}")
_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,4}(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?")


class EvidenceError(ValueError):
    """An operator-safe refusal code."""


def require(condition, code="invalid_evidence"):
    if not condition:
        raise EvidenceError(code)


def closed(value, fields):
    require(type(value) is dict and value.keys() == set(fields))


def count(value, *, optional=False):
    return optional and value is None or type(value) is int and 0 <= value <= _MAX_COUNT


def is_digest(value):
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _unique(pairs):
    value = dict(pairs)
    require(len(pairs) == len(value), "duplicate_json_member")
    return value


def _non_integer(_):
    raise EvidenceError("invalid_json_number")


def parse(raw):
    require(type(raw) is bytes and len(raw) <= LIMIT, "evidence_limit_exceeded")
    try:
        return json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique,
            parse_float=_non_integer, parse_constant=_non_integer,
        )
    except EvidenceError:
        raise
    except (ValueError, RecursionError):
        raise EvidenceError("invalid_evidence_json") from None


def _repository_pins(values):
    require(type(values) is list and 1 <= len(values) <= 16)
    ids = []
    for pin in values:
        closed(pin, ("id", "commit", "tree"))
        name = pin["id"]
        require(type(name) is str and _REPO.fullmatch(name))
        commit, tree = pin["commit"], pin["tree"]
        require(type(commit) is str and _OID.fullmatch(commit))
        require(type(tree) is str and _OID.fullmatch(tree) and len(tree) == len(commit))
        ids.append(name)
    require(ids == sorted(set(ids)))


def _observations(mode, input_digest):
    closed(mode, MODE_FIELDS)
    require(mode["input_digest"] == input_digest, "comparison_inputs_differ")
    require(type(mode["decision"]) is str
            and any(mode["decision"] in outcomes.values() for outcomes in OUTCOMES.values()))
    for field in ("findings", "tests"):
        values = mode[field]
        require(
            type(values) is list and len(values) <= 128 and all(map(is_digest, values))
            and values == sorted(set(values))
        )
    require(all(count(mode[k], optional=True) for k in (
        "attempts", "initial_attempts", "charges", "parse_count", "source_bytes", "wire_bytes", "work_units",
        "usage_units", "index_units", "wall_ms", "peak_bytes", "disk_bytes", "repair_count",
    )))
    require(all(count(mode[k]) for k in (
        "required", "covered", "unsafe_omissions", "scope_escapes", "leaks", "dispatches",
    )))
    require(mode["covered"] <= mode["required"])
    require(mode["first_attempt_success"] is None or type(mode["first_attempt_success"]) is bool)
    require(all(mode[k] is None or is_digest(mode[k]) for k in ("receipt", "operation")))


def target_key(row):
    return (row["product"], row["platform"], row["python"], row["route"])


def row_key(row):
    return (*target_key(row), row["scenario"])


def _target(value):
    require(value["product"] in PRODUCTS and value["route"] in ROUTES)
    require(value["platform"] in PLATFORMS and value["python"] in PYTHONS)


def _row(row):
    closed(row, (
        "product", "platform", "python", "route", "scenario", "evidence", "inputs",
        "standalone", "integrated", "checks", "replay", "restart",
    ))
    _target(row)
    require(type(row["scenario"]) is str and row["scenario"] in OUTCOMES)
    require(row["evidence"] in ("fixture_only", "source_only", "installed_offline"))
    inputs = row["inputs"]
    closed(inputs, ("repositories", *BOUND_FIELDS))
    _repository_pins(inputs["repositories"])
    require(all(is_digest(inputs[k]) for k in BOUND_FIELDS))
    input_digest = digest(inputs)
    for key in ("standalone", "integrated"):
        _observations(row[key], input_digest)
    closed(row["checks"], CHECKS)
    require(all(type(v) is bool for v in row["checks"].values()))
    for key in ("replay", "restart"):
        closed(row[key], EFFECTS)
        require(all(count(v) for v in row[key].values()))


def validate_input(doc):
    closed(doc, ("schema", "builds", "qualifications", "targets", "projection", "rows"))
    require(doc["schema"] == SCHEMA, "unsupported_evidence_schema")
    require(type(doc["builds"]) is dict and set(doc["builds"]) <= set(DISTRIBUTIONS))
    for build in doc["builds"].values():
        closed(build, ("revision", "version", "sha256"))
        require(type(build["revision"]) is str and _OID.fullmatch(build["revision"]))
        version = build["version"]
        require(type(version) is str and len(version) <= 64 and _VERSION.fullmatch(version))
        require(is_digest(build["sha256"]))
    qualifications = doc["qualifications"]
    require(type(qualifications) is dict and set(qualifications) <= set(PRODUCTS))
    require(all(map(is_digest, qualifications.values())))
    require(type(doc["targets"]) is list and len(doc["targets"]) <= 64)
    targets = set()
    for target in doc["targets"]:
        closed(target, ("product", "platform", "python", "route"))
        _target(target)
        key = target_key(target)
        require(key not in targets, "duplicate_target")
        targets.add(key)
    if (projection := doc["projection"]) is not None:
        closed(projection, ("snapshot_digest", "extractions", "readers", "evidence"))
        require(projection["evidence"] in ("fixture_only", "source_only", "installed_offline"))
        require(is_digest(projection["snapshot_digest"]) and count(projection["extractions"]))
        readers = projection["readers"]
        require(type(readers) is dict and set(readers) <= set(PRODUCTS))
        require(all(v in ("verified", "incomplete", "unverified", "denied") for v in readers.values()))
    require(type(doc["rows"]) is list and len(doc["rows"]) <= MAX_ROWS)
    rows = set()
    for row in doc["rows"]:
        _row(row)
        key = row_key(row)
        require(key[:-1] in targets, "unplanned_cell")
        require(key not in rows, "duplicate_cell")
        rows.add(key)


def validate_proof(proof):
    closed(proof, (
        "schema", "product", "qualification", "build", "core_build", "projection",
        "evidence", "checks", "rows", "unsupported_routes",
    ))
    require(proof["schema"] == PROOF_SCHEMA and proof["evidence"] == "installed_offline")
    product = proof["product"]
    require(type(product) is str and product in QUALIFICATION)
    require(proof["qualification"] == QUALIFICATION[product])
    require(all(is_digest(proof[k]) for k in ("build", "core_build", "projection")))
    closed(proof["checks"], INSTALL_CHECKS)
    require(all(flag is True for flag in proof["checks"].values()))
    rows = proof["rows"]
    require(
        type(rows) is list and len(rows) <= MAX_ROWS and all(map(is_digest, rows))
        and rows == sorted(set(rows))
    )
    routes = proof["unsupported_routes"]
    require(
        type(routes) is list and all(r in ("api", "native_cli") for r in routes)
        and routes == sorted(set(routes))
    )
