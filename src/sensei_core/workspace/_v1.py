"""Closed shapes and invariants for the frozen workspace v1 exports."""

import hashlib
import re
from datetime import datetime

from ._read import ARRAY_LIMIT, check_redaction, require

PRODUCTS = ("manager-sensei", "code-sensei", "review-sensei", "qa-sensei")

ROOT = "sensei.workspace.root/1.0"
MANIFEST = "sensei.workspace.run-manifest/1.0"
CHECKPOINT = "sensei.workspace.checkpoint/1.0"
EVENT = "sensei.workspace.event/1.0"
ARTIFACT = "sensei.workspace.artifact-ref/1.0"

_DIGEST = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_NAMESPACE = re.compile(r"[A-Za-z0-9._-]{1,48}--[0-9a-f]{12}")
_MEDIA = re.compile(r"[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*", re.IGNORECASE | re.ASCII)
_CHECKPOINT_FILE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,238}\.checkpoint\.json")
_DEVICE_STEM = re.compile(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])", re.IGNORECASE | re.ASCII)

AUTHORITY_MODES = (
    "native_authoritative", "adopted_native", "projected_from_remote", "read_only_replica",
)
WRITERS = ("eligible_native_owner", "inspect_only", "held_requires_reconcile")
ACK_STATES = (
    "not_started", "intent_committed", "dispatched_unacknowledged", "receipt_staged",
    "acknowledged", "not_sent", "unknown", "superseded",
)
EFFECTS = ("not_requested", "not_sent", "pending", "confirmed", "unknown")
EXECUTION = ("not_started", "running", "completed", "failed", "cancelled", "unknown")
ACTIONS = ("inspect", "reconcile", "resume", "replay", "hold", "unsupported")
FRESHNESS_MODES = ("fresh_readback", "last_seen_export", "offline_archive")
CLASSIFICATIONS = (
    "redacted_export", "immutable_snapshot", "native_receipt_export", "evidence_bundle_ref",
    "derived_view",
)


def is_text(value, limit, *, empty=False):
    return (
        type(value) is str
        and len(value) <= limit
        and (empty or bool(value.strip()))
        and all(char != "\0" and not 0xD800 <= ord(char) <= 0xDFFF for char in value)
    )


def is_digest(value):
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def _validate_basename(name, pattern, reason):
    require(
        type(name) is str and len(name) <= 255 and pattern.fullmatch(name)
        and not name.startswith(".") and ".." not in name
        and not _DEVICE_STEM.fullmatch(name.partition(".")[0]),
        reason,
    )


def validate_namespace(value):
    _validate_basename(value, _NAMESPACE, "invalid_run_namespace")


def validate_checkpoint_filename(name):
    _validate_basename(name, _CHECKPOINT_FILE, "unsafe_checkpoint_path")


def _members(doc, required, optional=()):
    require(type(doc) is dict)
    require(not doc.keys() - set(required) - set(optional), "unexpected_fields", "unsupported")
    require(not set(required) - doc.keys(), "required_fields_missing", "missing_evidence")


def _strings(doc, bounds):
    for key, limit in bounds.items():
        require(is_text(doc[key], limit))


def _nullable_strings(doc, bounds):
    for key, limit in bounds.items():
        if doc.get(key) is not None:
            require(is_text(doc[key], limit, empty=True))


def _integer(value, minimum=0):
    require(type(value) is int and value >= minimum)


def _common(doc, schema, fields, optional=(), *, layout=False):
    require(type(doc) is dict)
    require(doc.get("schema") == schema, "unsupported_schema_version", "unsupported")
    _members(doc, ("schema", "contract_version", *fields), optional)
    require(doc["contract_version"] == "1.0.0", "unsupported_schema_version", "unsupported")
    if layout:
        require(
            type(doc["layout_version"]) is int and doc["layout_version"] == 1,
            "unsupported_layout_version",
            "unsupported",
        )
    identity = doc["workspace_id"]
    require(type(identity) is str and _ID.fullmatch(identity))
    check_redaction(doc)


def _backend(doc):
    flags = ("authoritative_eligible", "durable_across_job_loss", "single_writer_fenced")
    _members(doc, ("kind", *flags), ("backend_ref",))
    kind = doc["kind"]
    require(
        kind in ("local_private_fs", "hosted_durable_private", "unavailable"),
        "unsupported_storage_backend",
        "unsupported",
    )
    require(all(type(doc[flag]) is bool for flag in flags))
    _nullable_strings(doc, {"backend_ref": 256})
    eligible, durable, fenced = (doc[flag] for flag in flags)
    require(
        (kind != "unavailable" or not (eligible or durable))
        and (kind != "hosted_durable_private" or not eligible or (durable and fenced)),
        "unsupported_storage_backend",
        "unsupported",
    )


def timestamp(value):
    require(is_text(value, 64) and "T" in value, "invalid_freshness")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        require(False, "invalid_freshness")
    require(parsed.tzinfo is not None, "invalid_freshness")
    return parsed


def _export(doc, run_key):
    require(doc["product"] in PRODUCTS, "unsupported_product", "unsupported")
    _strings(doc, {"repository_id": 256, run_key: 128})
    validate_namespace(doc["run_namespace"])
    suffix = hashlib.sha256(f'{doc["repository_id"]}\0{doc[run_key]}'.encode()).hexdigest()[:12]
    require(doc["run_namespace"].endswith(f"--{suffix}"), "run_namespace_collision")
    require(is_digest(doc["subject_ref"]))
    require(doc["authority_mode"] in AUTHORITY_MODES)
    require(doc["writer_eligibility"] in WRITERS)
    require(
        doc["authority_mode"] != "read_only_replica"
        or doc["writer_eligibility"] != "eligible_native_owner",
        "readonly_copy_cannot_write",
    )
    freshness = doc["freshness"]
    _members(freshness, ("mode", "observed_at"))
    require(freshness["mode"] in FRESHNESS_MODES, "unsupported_freshness_mode", "unsupported")
    timestamp(freshness["observed_at"])
    require(doc["record_authority"] == "immutable_export", "authority_escalation_refused")
    _redaction_flags(doc)
    _nullable_strings(doc, {"story_id": 128})


def _redaction_flags(doc):
    require(
        doc["contains_secrets"] is False and doc["contains_raw_prompt"] is False,
        "secret_leak_detected",
    )


def validate_root(doc):
    _common(
        doc, ROOT,
        ("layout_version", "workspace_id", "created_at", "authority_model", "storage_backend",
         "privacy_policy", "retention_policy"),
        layout=True,
    )
    _strings(doc, {"created_at": 64})
    require(doc["authority_model"] == "per_product_native_owner", "authority_escalation_refused")
    _backend(doc["storage_backend"])
    privacy = {
        "shared_exports_redacted": True, "forbid_secrets": True, "forbid_raw_prompts": True,
        "allow_private_logs": False,
    }
    _members(doc["privacy_policy"], privacy)
    require(
        all(doc["privacy_policy"][key] is value for key, value in privacy.items()),
        "unsafe_privacy_policy",
    )
    retention = (
        "keep_all_originals", "retain_unknown_effects", "retain_pending_operations",
        "retain_allowances",
    )
    _members(doc["retention_policy"], (*retention, "min_retention_days"))
    require(all(doc["retention_policy"][key] is True for key in retention), "unsafe_retention_policy")
    _integer(doc["retention_policy"]["min_retention_days"], 1)


def validate_manifest(doc):
    _common(
        doc, MANIFEST,
        ("layout_version", "workspace_id", "product", "repository_id", "native_run_id",
         "run_namespace", "subject_ref", "admitted_revision", "authority_mode", "writer_eligibility",
         "freshness", "storage_backend", "native_store", "schema_versions", "created_at",
         "updated_at", "record_authority", "contains_secrets", "contains_raw_prompt"),
        ("story_id", "initiative_id", "ticket_refs"),
        layout=True,
    )
    _export(doc, "native_run_id")
    _integer(doc["admitted_revision"])
    _strings(doc, {"created_at": 64, "updated_at": 64})
    _nullable_strings(doc, {"initiative_id": 128})
    tickets = doc.get("ticket_refs", [])
    require(type(tickets) is list)
    require(len(tickets) <= ARRAY_LIMIT, "read_limit_exceeded", "unsupported")
    require(all(is_text(ticket, 128) for ticket in tickets))
    _backend(doc["storage_backend"])
    require(
        doc["storage_backend"]["authoritative_eligible"]
        or doc["writer_eligibility"] != "eligible_native_owner",
        "unsupported_storage_backend",
        "unsupported",
    )
    store = doc["native_store"]
    _members(
        store, ("kind", "locator", "native_schema_version", "identity_sha256"),
        ("inode", "device", "adopted_from"),
    )
    require(
        store["kind"] in ("sqlite_v1", "sqlite_v2", "sqlite_private", "frozen_bundle",
                          "remote_pr_ledger", "planner_draft"),
        "unsupported_native_store",
        "unsupported",
    )
    _strings(store, {"locator": 512, "native_schema_version": 128})
    require(is_digest(store["identity_sha256"]))
    _nullable_strings(store, {"adopted_from": 512})
    for key in ("device", "inode"):
        if store.get(key) is not None:
            _integer(store[key])
    versions = {"checkpoint": CHECKPOINT, "event": EVENT, "artifact_ref": ARTIFACT}
    _members(doc["schema_versions"], versions, ("native_receipt",))
    require(
        all(doc["schema_versions"][kind] == version for kind, version in versions.items()),
        "unsupported_schema_version",
        "unsupported",
    )
    _nullable_strings(doc["schema_versions"], {"native_receipt": 128})


def validate_checkpoint(doc):
    _common(
        doc, CHECKPOINT,
        ("workspace_id", "product", "repository_id", "run_id", "run_namespace", "stage_id",
         "revision", "subject_ref", "input_refs", "output_refs", "native_operation_id",
         "native_sequence", "correlation_id", "execution_state", "effect_certainty",
         "acknowledgment_state", "next_safe_action", "authority_mode", "writer_eligibility",
         "freshness", "record_authority", "redacted_reason", "contains_secrets",
         "contains_raw_prompt", "recorded_at"),
        ("story_id",),
    )
    _export(doc, "run_id")
    _strings(doc, {"stage_id": 128, "correlation_id": 128, "recorded_at": 64})
    require(is_text(doc["redacted_reason"], 512, empty=True))
    if doc["native_operation_id"] is not None:
        require(is_text(doc["native_operation_id"], 128))
    _integer(doc["revision"])
    _integer(doc["native_sequence"])
    require(doc["execution_state"] in EXECUTION and doc["effect_certainty"] in EFFECTS)
    require(doc["acknowledgment_state"] in ACK_STATES)
    require(doc["next_safe_action"] in ACTIONS, "unsupported_next_action", "unsupported")
    require(
        doc["authority_mode"] != "read_only_replica" or doc["next_safe_action"] != "resume",
        "readonly_copy_cannot_write",
    )
    for key in ("input_refs", "output_refs"):
        require(type(doc[key]) is list)
    require(
        len(doc["input_refs"]) + len(doc["output_refs"]) <= ARRAY_LIMIT,
        "read_limit_exceeded",
        "unsupported",
    )


def validate_artifact(ref):
    _members(
        ref,
        ("schema", "sha256", "bytes", "media_type", "relative_path", "kind", "producer",
         "producer_run_id", "schema_version", "subject_ref", "classification", "provenance",
         "contains_secrets", "contains_raw_prompt"),
    )
    require(ref["schema"] == ARTIFACT, "unsupported_schema_version", "unsupported")
    require(is_digest(ref["sha256"]) and is_digest(ref["subject_ref"]))
    require(ref["relative_path"] == f'artifacts/sha256/{ref["sha256"]}', "unsafe_artifact_path")
    _integer(ref["bytes"])
    _strings(ref, {"kind": 64, "producer_run_id": 128, "schema_version": 128, "provenance": 128})
    require(
        is_text(ref["media_type"], 128) and _MEDIA.fullmatch(ref["media_type"]),
        "artifact_media_type_mismatch",
    )
    require(ref["producer"] in PRODUCTS, "untrusted_artifact_producer")
    require(ref["classification"] in CLASSIFICATIONS)
    _redaction_flags(ref)
