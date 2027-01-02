"""Closed schema, constants, and strict parser for E2E activation conformance (EN-05..EN-08).

This module is strictly stdlib-only and keeps `sensei-core` completely independent of
sibling product checkouts. All inputs are redacted, synthetic/offline, and validated
with fail-closed checks (rejecting duplicate JSON keys, non-integer counts, unknown
fields, secret keys, and private host path leakage).
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

INPUT_SCHEMA = "sensei.activation-campaign/1"
MANIFEST_SCHEMA = "sensei.activation-manifest/1"

PRODUCTS = ("code-sensei", "manager-sensei", "review-sensei", "qa-sensei")
DISTRIBUTIONS = ("sensei-core", *PRODUCTS)

CASES = ("S0", "S1", "P0", "P1", "E0", "E1", "E2", "R0")
CASE_MODES: dict[str, str] = {
    "S0": "standalone",
    "S1": "standalone",
    "P0": "preview",
    "P1": "preview",
    "E0": "enabled",
    "E1": "enabled",
    "E2": "enabled",
    "R0": "standalone",
}
ZERO_EFFECT_CASES = frozenset({"P0", "P1", "E1"})
NO_CORE_IMPORT_CASES = frozenset({"S0", "S1"})

REQUIRED_VARIANTS: dict[str, tuple[str, ...]] = {
    "S0": ("core_absent",),
    "S1": ("core_installed_unactivated",),
    "P0": ("authorized_preview",),
    "P1": ("stale_or_changed_hold",),
    "E0": ("cold", "warm", "changed_revision"),
    "E1": ("core_absent", "incompatible_same_version_build"),
    "E2": ("eviction", "lost_ack", "damaged_record", "fresh_process_readback"),
    "R0": ("new_standalone_ok", "admitted_downgrade_refused"),
}

PLATFORMS = ("linux", "macos")
ROUTE_CLASSES = ("offline", "api", "native_cli")
EFFECT_COUNTERS = ("dispatches", "charges", "tests", "approvals", "writes")

CASE_STATUSES = ("verified", "held", "unverified", "failed")
SUPPORT_STATES = ("verified_offline", "verified_loopback", "held", "unsupported", "unverified")
VERIFIED_OFFLINE_TRANSPORTS = frozenset({"offline", "offline_local_probe"})
VERIFIED_LOOPBACK_TRANSPORTS = frozenset(
    {"loopback_http_127_0_0_1", "loopback_http", "local_loopback"}
)
VERIFIED_SAFE_TRANSPORTS = VERIFIED_OFFLINE_TRANSPORTS | VERIFIED_LOOPBACK_TRANSPORTS
CANDIDATE_STATES = ("pre_merge_enablement_candidate", "merged_release_candidate", "synthetic_fixture")
HOSTED_WIRING_STATES = ("supported_offline_ci", "typed_refusal_held")

BOUNDARY_MUTATIONS = (
    "destination",
    "grant",
    "final_field",
    "omitted_mandatory_field",
    "attachment",
    "tool_visibility",
    "privacy_canary",
    "revocation_race",
    "concurrent_task_isolation",
)

ATTEMPT_CLASSES = (
    "succeeded",
    "failed_billable",
    "interrupted",
    "duplicate_replay",
    "unknown_delivery",
)

ISOLATION_CHECK_KEYS = (
    "swapped_receipt_rejected",
    "stale_checkpoint_rejected",
    "exhausted_budget_rejected",
    "wrong_task_identity_rejected",
    "readonly_export_non_authoritative",
    "cross_task_leakage_zero",
)

ROLLBACK_CHECK_KEYS = (
    "new_work_standalone_ok",
    "admitted_downgrade_refused",
    "original_receipts_preserved",
    "lost_ack_stays_held",
    "missing_receipt_stays_held",
)

INSTALL_CHECK_NAMES = (
    "clean_core_absent",
    "clean_core_present",
    "source_dist_supported",
    "upgrade_from_older",
    "same_version_incompatible_rejected",
    "missing_optional_deps",
    "downgrade_and_rollback",
    "packaged_help_and_guide",
    "trusted_host_config",
    "recovery_hold_retained",
)

INDEPENDENT_GATE_KEYS = (
    "w3_paired_qualification",
    "qa_r6_probe_approval",
    "code_linux_host_leg",
    "live_provider_inference",
    "hosted_publication",
)

ALWAYS_HELD_GATES = frozenset({"live_provider_inference", "hosted_publication"})

LIMIT_BYTES = 4 * 1024 * 1024
_MAX_COUNT = (1 << 53) - 1
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_OID_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_VERSION_RE = re.compile(
    r"^[0-9]+(?:\.[0-9]+){1,4}(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?$"
)
_PRIVATE_PATH_RE = re.compile(r"(?:/Users/|/home/|C:\\Users\\)")
_SECRET_KEY_TOKENS = (
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "private_key",
    "bearer_token",
    "auth_token",
)


class ActivationValidationError(ValueError):
    """Operator-safe validation refusal with a stable reason code."""


def require(condition: bool, code: str = "invalid_campaign") -> None:
    if not condition:
        raise ActivationValidationError(code)


def is_digest(value: Any) -> bool:
    return type(value) is str and _DIGEST_RE.fullmatch(value) is not None


def is_oid(value: Any) -> bool:
    return type(value) is str and _OID_RE.fullmatch(value) is not None


def is_version(value: Any) -> bool:
    return type(value) is str and len(value) <= 64 and _VERSION_RE.fullmatch(value) is not None


def is_count(value: Any, *, optional: bool = False) -> bool:
    if optional and value is None:
        return True
    return type(value) is int and 0 <= value <= _MAX_COUNT


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("ascii")


def canonical_digest(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def sha256_file(path: str | Path) -> str:
    hasher = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate_json_member")
    return result


def _reject_non_integer(_: str) -> Any:
    raise ActivationValidationError("invalid_json_number")


def parse_campaign_bytes(raw: bytes) -> dict[str, Any]:
    """Parse canonical UTF-8 JSON campaign input, rejecting duplicates and floats."""
    require(type(raw) is bytes and len(raw) <= LIMIT_BYTES, "campaign_limit_exceeded")
    try:
        doc = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_pairs,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except ActivationValidationError:
        raise
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise ActivationValidationError("invalid_campaign_json") from None
    require(type(doc) is dict, "invalid_campaign_root")
    return doc


def read_campaign_file(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    require(target.is_file() and not target.is_symlink(), "unreadable_campaign_input")
    raw = target.read_bytes()
    return parse_campaign_bytes(raw)


def scan_redaction_hygiene(value: Any, *, path: str = "$") -> list[str]:
    """Ensure evidence contains no credential field names or unredacted user home paths."""
    issues: list[str] = []
    if type(value) is dict:
        for key, item in value.items():
            lowered = str(key).lower()
            if any(tok in lowered for tok in _SECRET_KEY_TOKENS):
                issues.append(f"forbidden_secret_field:{path}.{key}")
            issues.extend(scan_redaction_hygiene(item, path=f"{path}.{key}"))
    elif type(value) is list:
        for idx, item in enumerate(value):
            issues.extend(scan_redaction_hygiene(item, path=f"{path}[{idx}]"))
    elif type(value) is str and _PRIVATE_PATH_RE.search(value):
        issues.append(f"private_path_leak:{path}")
    return issues


def validate_counter_map(value: Any, code: str = "invalid_effect_counters") -> None:
    require(type(value) is dict and set(value.keys()) == set(EFFECT_COUNTERS), code)
    for key in EFFECT_COUNTERS:
        require(is_count(value[key]), code)


def validate_closed_keys(value: Any, expected: tuple[str, ...], code: str) -> None:
    require(type(value) is dict and set(value.keys()) == set(expected), code)
