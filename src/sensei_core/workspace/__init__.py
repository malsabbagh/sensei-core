"""Offline diagnostics for immutable workspace v1 exports."""

import hashlib
import os
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

from . import _v1 as v1
from ._read import (
    ARRAY_LIMIT,
    ARTIFACT_LIMIT,
    ARTIFACT_TOTAL_LIMIT,
    METADATA_LIMIT,
    Refusal,
    check_redaction,
    check_text,
    directory,
    local_path,
    parse,
    read_file,
    require,
    supported,
)

__all__ = ["add_cli", "add_doctor_args", "doctor_workspace", "inspect_workspace", "verify_checkpoint"]

DEFAULT_MAX_AGE = 24 * 60 * 60
EXIT_CODES = {
    "verified": 0,
    "stale": 3,
    "unsupported": 4,
    "incomplete": 5,
    "missing_evidence": 6,
    "unknown_effect": 7,
    "invalid": 8,
}
_NATIVE_INSPECT = {
    "manager-sensei": "manager-sensei workspace inspect",
    "code-sensei": "code-sensei workspace inspect",
    "review-sensei": "review-sensei-github workspace offline-status",
    "qa-sensei": "qa-sensei workspace-inspect",
}
_NATIVE_RECONCILE = {
    "manager-sensei": "Have the owner reconcile the original operation against the native journal.",
    "code-sensei": "Have the owner reconcile the exact operation with native evidence and revision.",
    "review-sensei": "Have the owner reconcile the original operation against the hosted PR ledger.",
    "qa-sensei": "Have the owner reconcile the original journal and retained evidence bundle.",
}
_RETENTION = (
    "Status views are disposable. Preserve original receipts, pending and unknown operations, "
    "and allowance records under the owning product's retention policy."
)


def _report(status, reason, *, product=None, action="hold", **details):
    guidance = {
        "inspect": "Inspect the retained export and confirm current state with the native owner.",
        "hold": "Hold and have the native owner inspect the original run and retained evidence.",
        "native_replay_check": "Have the owner verify replay against the original retained receipt.",
        "native_reconcile": _NATIVE_RECONCILE.get(
            product, "Have the owner reconcile the exact original operation before any retry."
        ),
    }
    return {
        "status": status,
        "reason": reason,
        "exit_code": EXIT_CODES[status],
        "dispatch_authority": False,
        "next_step": action,
        "guidance": guidance[action],
        "retention": _RETENTION,
        **({"product": product, "native_inspect": _NATIVE_INSPECT[product]} if product else {}),
        **details,
    }


def _failure(error, product=None):
    return _report(error.status, error.reason, product=product)


def _read_json(parent, name, *, missing):
    return parse(read_file(parent, name, missing=missing))


def _resolve_root(root, config):
    if root is not None:
        return local_path(root), "cli"
    if "SENSEI_DIR" in os.environ:
        return local_path(os.environ["SENSEI_DIR"]), "env"
    if config is not None:
        path = local_path(config)
        with directory(path.parent.parts, missing="workspace_config_missing") as fd:
            doc = _read_json(fd, path.name, missing="workspace_config_missing")
        require(type(doc.get("workspace", {})) is dict, "invalid_workspace_root")
        if "root" in doc.get("workspace", {}):
            setting = doc["workspace"]["root"]
            require(v1.is_text(setting, 4096), "invalid_workspace_root")
            return local_path(path.parent / setting), "config"
    return None, "unset"


def _select_run(product, run_namespace, *, optional=False):
    if optional and product is None and run_namespace is None:
        return
    require(product in v1.PRODUCTS, "unsupported_product", "unsupported")
    v1.validate_namespace(run_namespace)


def _validate_pins(subject_ref, native_identity):
    for pin in (subject_ref, native_identity):
        require(pin is None or v1.is_digest(pin), "invalid_source_pin")


def _clock(now, max_age_seconds):
    if now is None:
        now = datetime.now(UTC)
    require(isinstance(now, datetime) and now.utcoffset() is not None, "invalid_freshness_policy")
    require(
        type(max_age_seconds) is int and 0 <= max_age_seconds <= 2_147_483_647,
        "invalid_freshness_policy",
    )
    return now


def _is_stale(doc, now, max_age_seconds):
    freshness = doc["freshness"]
    age = now - v1.timestamp(freshness["observed_at"])
    return (
        freshness["mode"] != "fresh_readback"
        or age > timedelta(seconds=max_age_seconds)
        or age < -timedelta(minutes=5)
    )


def _root_manifest(fd):
    root = _read_json(fd, "workspace.v1.json", missing="workspace_manifest_missing")
    v1.validate_root(root)
    return root


def _run_path(product, run_namespace):
    return (product, "v1", "runs", run_namespace)


@contextmanager
def _run(root_fd, workspace, product, run_namespace, native_identity):
    with directory(
        _run_path(product, run_namespace), parent=root_fd, missing="run_manifest_missing"
    ) as fd:
        doc = _read_json(fd, "manifest.json", missing="run_manifest_missing")
        v1.validate_manifest(doc)
        require(
            doc["workspace_id"] == workspace["workspace_id"]
            and doc["product"] == product
            and doc["run_namespace"] == run_namespace,
            "run_namespace_collision",
        )
        require(
            native_identity is None or doc["native_store"]["identity_sha256"] == native_identity,
            "source_identity_mismatch",
        )
        yield fd, doc


def _cache(run_fd):
    try:
        with directory(("status",), parent=run_fd, missing="cache_miss") as fd:
            read_file(fd, "derived-status.json", missing="cache_miss", presence=True)
    except Refusal as error:
        if error.reason == "cache_miss":
            return "missing"
        # A derived view is never used as evidence, including when unsafe.
        return "ignored_unsafe"
    return "present"


def _peers(root_fd, workspace):
    peers = {}
    for product in v1.PRODUCTS:
        try:
            with (
                directory((product,), parent=root_fd, missing="peer_absent") as peer_fd,
                directory(("v1", "runs"), parent=peer_fd, missing="peer_v1_unavailable"),
            ):
                peers[product] = "present"
        except Refusal as error:
            peers[product] = {
                "peer_absent": "absent",
                "peer_v1_unavailable": "incomplete",
            }.get(error.reason, "unsafe")
    details = {"peers": peers}
    if "unsafe" in peers.values():
        return _report("invalid", "unsafe_workspace_path", **details)
    if workspace["storage_backend"]["kind"] == "unavailable":
        return _report("incomplete", "storage_unavailable", **details)
    if "incomplete" in peers.values():
        return _report("incomplete", "peer_v1_unavailable", **details)
    return _report("verified", "workspace_manifest_verified", action="inspect", **details)


def inspect_workspace(
    root=None, *, config=None, product=None, run_namespace=None, subject_ref=None,
    native_identity=None, max_age_seconds=DEFAULT_MAX_AGE, now=None,
):
    """Read the root and peer presence, or one selected run's manifest and cache presence."""
    safe_product = product if product in v1.PRODUCTS else None
    try:
        _select_run(product, run_namespace, optional=True)
        _validate_pins(subject_ref, native_identity)
        require(
            product is not None or (subject_ref is None and native_identity is None),
            "run_selector_required",
        )
        now = _clock(now, max_age_seconds)
        path, source = _resolve_root(root, config)
        if path is None:
            require(product is None, "workspace_not_configured", "missing_evidence")
            return _report("verified", "workspace_not_configured", configured=False, action="inspect")
        with directory(path.parts) as root_fd:
            workspace = _root_manifest(root_fd)
            if product is None:
                return {**_peers(root_fd, workspace), "configured": True, "root_source": source}
            with _run(root_fd, workspace, product, run_namespace, native_identity) as (fd, doc):
                details = {"product": product, "cache": _cache(fd), "root_source": source,
                           "freshness_mode": doc["freshness"]["mode"]}
                if workspace["storage_backend"]["kind"] == "unavailable" or (
                    doc["storage_backend"]["kind"] == "unavailable"
                ):
                    return _report("incomplete", "storage_unavailable", **details)
                if subject_ref is not None and subject_ref != doc["subject_ref"]:
                    return _report("stale", "subject_changed", **details)
                if _is_stale(doc, now, max_age_seconds):
                    return _report("stale", "export_not_fresh", **details)
                return _report("verified", "run_manifest_verified", action="inspect", **details)
    except Refusal as error:
        return _failure(error, safe_product)


def _producer_grants(grants):
    require(type(grants) in (tuple, list) and len(grants) <= ARRAY_LIMIT, "invalid_producer_grant")
    trusted = set()
    for grant in grants:
        require(
            type(grant) in (tuple, list) and len(grant) == 2 and grant[0] in v1.PRODUCTS
            and v1.is_text(grant[1], 128),
            "invalid_producer_grant",
        )
        trusted.add(tuple(grant))
    return trusted


def _read_artifact(parent, ref):
    media = ref["media_type"].lower()
    structured = media == "application/json" or media.endswith("+json")
    require(structured or media.startswith("text/"), "artifact_media_type_unsupported", "unsupported")
    limit = METADATA_LIMIT if structured else ARTIFACT_LIMIT
    raw = read_file(parent, ref["sha256"], missing="artifact_missing", limit=limit, size=ref["bytes"])
    require(hashlib.sha256(raw).hexdigest() == ref["sha256"], "artifact_digest_mismatch")
    if structured:
        check_redaction(parse(raw, invalid="artifact_media_type_mismatch", object_required=False))
    else:
        try:
            value = raw.decode("utf-8")
        except UnicodeError:
            raise Refusal("artifact_media_type_mismatch") from None
        require("\0" not in value, "artifact_media_type_mismatch")
        check_text(value)


def _verify_refs(fd, doc, trusted):
    checks = {}
    total = 0
    output_evidence = False
    for key in ("input_refs", "output_refs"):
        for ref in doc[key]:
            v1.validate_artifact(ref)
            require((ref["producer"], ref["producer_run_id"]) in trusted, "untrusted_artifact_producer")
            require(ref["subject_ref"] == doc["subject_ref"], "artifact_subject_changed", "stale")
            if ref["classification"] == "derived_view":
                continue
            digest = ref["sha256"]
            size_and_media = (ref["bytes"], ref["media_type"].lower())
            if digest in checks:
                previous = checks[digest]
                require(
                    (previous["bytes"], previous["media_type"].lower()) == size_and_media,
                    "conflicting_artifact_refs",
                )
            else:
                checks[digest] = ref
                total += ref["bytes"]
            output_evidence |= key == "output_refs"
    require(total <= ARTIFACT_TOTAL_LIMIT, "read_limit_exceeded", "unsupported")
    if checks:
        with directory(("artifacts", "sha256"), parent=fd, missing="artifact_missing") as artifacts:
            for ref in checks.values():
                _read_artifact(artifacts, ref)
    return len(checks), output_evidence


def _checkpoint_report(fd, doc, manifest, *, stale, storage_available, trusted):
    product = manifest["product"]
    ack = doc["acknowledgment_state"]
    effect = doc["effect_certainty"]
    next_action = doc["next_safe_action"]
    details = {"freshness_mode": doc["freshness"]["mode"], "product": product}
    if ack in ("unknown", "intent_committed", "dispatched_unacknowledged") or effect in (
        "unknown", "pending",
    ):
        try:
            details["artifacts_verified"], _ = _verify_refs(fd, doc, trusted)
            details["evidence_status"] = "verified"
        except Refusal as error:
            details["evidence_status"] = error.status
            details["evidence_issue"] = error.reason
        if next_action in ("resume", "replay"):
            details["unsafe_export_action"] = True
        return _report(
            "unknown_effect", "original_effect_unconfirmed",
            action="native_reconcile",
            original_operation_recorded=doc["native_operation_id"] is not None,
            **details,
        )
    details["artifacts_verified"], output_evidence = _verify_refs(fd, doc, trusted)
    terminal = doc["execution_state"] in ("completed", "failed", "cancelled")
    replay = terminal and ack == "acknowledged" and next_action == "replay"
    if (
        ack == "receipt_staged" or (terminal and effect == "confirmed") or replay
    ) and not output_evidence:
        return _report("missing_evidence", "required_output_missing", **details)
    if replay and doc["native_operation_id"] is None:
        return _report("missing_evidence", "original_operation_missing", **details)
    if ack == "superseded":
        return _report("stale", "operation_superseded", **details)
    if stale is not None:
        return _report("stale", stale, **details)
    if not storage_available:
        return _report("incomplete", "storage_unavailable", **details)
    if next_action == "unsupported":
        return _report("unsupported", "native_stage_unsupported", **details)
    if replay:
        return _report(
            "verified", "terminal_export_verified", action="native_replay_check", **details
        )
    if (
        not terminal or ack not in ("acknowledged", "not_sent")
        or next_action in ("hold", "reconcile", "resume", "replay")
    ):
        return _report("incomplete", "native_stage_unsettled", **details)
    return _report("verified", "checkpoint_export_verified", action="inspect", **details)


def verify_checkpoint(
    root=None, *, config=None, product, run_namespace, checkpoint, stage_id, subject_ref=None,
    revision=None, native_identity=None, trusted_producers=(), max_age_seconds=DEFAULT_MAX_AGE,
    now=None,
):
    """Inspect one immutable checkpoint and referenced artifact bytes without native readback."""
    safe_product = product if product in v1.PRODUCTS else None
    try:
        _select_run(product, run_namespace)
        v1.validate_checkpoint_filename(checkpoint)
        require(v1.is_text(stage_id, 128), "invalid_stage_id")
        _validate_pins(subject_ref, native_identity)
        require(revision is None or (type(revision) is int and revision >= 0), "invalid_revision")
        trusted = _producer_grants(trusted_producers)
        now = _clock(now, max_age_seconds)
        path, _ = _resolve_root(root, config)
        require(path is not None, "workspace_not_configured", "missing_evidence")
        with directory(path.parts) as root_fd:
            workspace = _root_manifest(root_fd)
            with _run(root_fd, workspace, product, run_namespace, native_identity) as (fd, manifest):
                with directory(("checkpoints",), parent=fd, missing="checkpoint_missing") as cp_fd:
                    doc = _read_json(cp_fd, checkpoint, missing="checkpoint_missing")
                v1.validate_checkpoint(doc)
                require(doc["stage_id"] == stage_id, "stage_identity_mismatch")
                require(
                    all(doc[key] == manifest[key] for key in (
                        "workspace_id", "product", "repository_id", "run_namespace",
                    )) and doc["run_id"] == manifest["native_run_id"],
                    "checkpoint_source_mismatch",
                )
                require(
                    manifest["authority_mode"] != "read_only_replica"
                    or (doc["authority_mode"] == "read_only_replica"
                        and doc["writer_eligibility"] != "eligible_native_owner"),
                    "readonly_copy_cannot_write",
                )
                stale = None
                if doc["subject_ref"] != manifest["subject_ref"] or (
                    subject_ref is not None and doc["subject_ref"] != subject_ref
                ):
                    stale = "subject_changed"
                elif revision is not None and doc["revision"] != revision:
                    stale = "stage_revision_changed"
                elif _is_stale(doc, now, max_age_seconds) or _is_stale(manifest, now, max_age_seconds):
                    stale = "export_not_fresh"
                trusted.add((product, manifest["native_run_id"]))
                storage_available = all(
                    item["storage_backend"]["kind"] != "unavailable"
                    for item in (workspace, manifest)
                )
                return _checkpoint_report(
                    fd, doc, manifest, stale=stale, storage_available=storage_available, trusted=trusted,
                )
    except Refusal as error:
        return _failure(error, safe_product)


def doctor_workspace(root=None, *, config=None):
    """Supply additive doctor diagnostics. Probe a workspace only when explicitly requested."""
    reader = {
        "layout_version": 1,
        "secure_reader_available": supported(),
        "dispatch_authority": False,
    }
    if root is not None or config is not None:
        reader["inspection"] = inspect_workspace(root, config=config)
    return reader


def add_cli(commands):
    """Register workspace inspect and checkpoint verify with the parent CLI."""
    from ._cli import register

    register(commands)


def add_doctor_args(parser):
    """Register arguments for callers that include doctor_workspace in their handler."""
    from ._cli import add_root_args

    add_root_args(parser)
