"""Workflow readiness and refusal diagnostics (EN-03).

Produces paired redacted JSON (`sensei.activation-explain/1`) and human output
with zero side effects, zero credential reads, and `authorization_granted: false`.
"""

from __future__ import annotations

from typing import Any

from .contract import (
    DIAGNOSTIC_SCHEMA,
    MODES,
    PRODUCTS,
    REASON_CATALOG,
    ROUTE_CLASSES,
    ActivationRequest,
    AllowedEffects,
    CompatibilityResult,
    ResolvedLimits,
)
from .profile import ActivationError, resolve_activation


def reason_table() -> list[dict[str, Any]]:
    """Return the stable reason-code and remediation table."""
    return [
        {
            "reason_code": spec.code,
            "status": spec.status,
            "exit_code": spec.exit_code,
            "remediation": spec.remediation,
        }
        for spec in sorted(REASON_CATALOG.values(), key=lambda s: s.code)
    ]


def _safe_label(value: Any, allowed: tuple[str, ...], fallback: str = "invalid") -> str:
    return value if isinstance(value, str) and value in allowed else fallback


def explain_activation(request: ActivationRequest) -> dict[str, Any]:
    """Return redacted `sensei.activation-explain/1` diagnostics without side effects.

    Never opens credentials, never writes cache/workspace/journal state, never
    echoes raw paths or secret/canary values, and always sets
    `authorization_granted: False` and `effects_occurred: False`.
    """
    try:
        resolution = resolve_activation(request)
    except ActivationError as exc:
        product = _safe_label(request.product, PRODUCTS, "unknown")
        workflow = (
            request.workflow
            if isinstance(request.workflow, str)
            and request.workflow.isascii()
            and len(request.workflow) <= 64
            and all(ch.isalnum() or ch in "._-" for ch in request.workflow)
            else "invalid"
        )
        route_class = _safe_label(request.route_class, ROUTE_CLASSES, "invalid")
        requested_mode = _safe_label(request.requested_mode, MODES, "invalid") if request.requested_mode is not None else "standalone"
        compat = CompatibilityResult(
            status="not_required",
            reason_code="ok",
            adapter_kind="absent",
            hooks_verified=False,
            core_version=None,
            capability_digest=None,
        )
        return {
            "schema": DIAGNOSTIC_SCHEMA,
            "product": product,
            "workflow": workflow,
            "route_class": route_class,
            "requested_mode": requested_mode,
            "effective_mode": "standalone",
            "core_version": None,
            "capability_digest": None,
            "adapter_compatibility": compat.to_dict(),
            "capabilities": {},
            "qualification_scope": "local_synthetic_only",
            "config_origins": {},
            "effective_limits": ResolvedLimits().public_dict(),
            "allowed_effects": AllowedEffects().to_dict(),
            "input_fingerprints": {},
            "coverage": "unknown",
            "cache_decision": "none",
            "budget_state": "zero",
            "status": exc.status,
            "reason_code": exc.reason_code,
            "affected_field": exc.field,
            "next_action": exc.remediation,
            "remediation": exc.remediation,
            "exit_code": exc.exit_code,
            "authorization_granted": False,
            "effects_occurred": False,
        }

    public = resolution.public_dict()
    return {
        "schema": DIAGNOSTIC_SCHEMA,
        "product": public["product"],
        "workflow": public["workflow"],
        "route_class": public["route_class"],
        "requested_mode": public["requested_mode"],
        "effective_mode": public["effective_mode"],
        "core_version": resolution.compatibility.core_version,
        "capability_digest": resolution.compatibility.capability_digest,
        "adapter_compatibility": public["adapter_compatibility"],
        "capabilities": public["capabilities"],
        "qualification_scope": (
            "offline_only" if public["route_class"] == "offline" else "local_synthetic_only"
        ),
        "config_origins": public["config_origins"],
        "effective_limits": public["effective_limits"],
        "allowed_effects": public["allowed_effects"],
        "input_fingerprints": public["input_fingerprints"],
        "coverage": public["coverage"],
        "cache_decision": public["cache_decision"],
        "budget_state": public["budget_state"],
        "status": public["status"],
        "reason_code": public["reason_code"],
        "affected_field": None,
        "next_action": public["remediation"],
        "remediation": public["remediation"],
        "exit_code": public["exit_code"],
        "authorization_granted": False,
        "effects_occurred": False,
    }


def format_explanation_human(doc: dict[str, Any]) -> str:
    """Render deterministic, redacted human output with exact parity to `explain_activation` JSON."""
    compat = doc["adapter_compatibility"]
    limits = doc["effective_limits"]
    lines = [
        f"schema: {doc['schema']}",
        f"product: {doc['product']}",
        f"workflow: {doc['workflow']}",
        f"route_class: {doc['route_class']}",
        f"mode: requested={doc['requested_mode']} effective={doc['effective_mode']}",
        f"core_version: {doc['core_version'] or 'none'}",
        f"capability_digest: {doc['capability_digest'] or 'none'}",
        (
            "adapter_compatibility: "
            f"status={compat['status']} adapter={compat['adapter_kind']} "
            f"hooks_verified={str(compat['hooks_verified']).lower()} reason={compat['reason_code']}"
        ),
        f"qualification_scope: {doc['qualification_scope']}",
        f"status: {doc['status']}",
        f"reason_code: {doc['reason_code']}",
        f"exit_code: {doc['exit_code']}",
        f"coverage: {doc['coverage']}",
        f"cache_decision: {doc['cache_decision']}",
        f"budget_state: {doc['budget_state']}",
        (
            "limits: "
            f"allow_network={str(limits['allow_network']).lower()} "
            f"budget_units={limits['budget_units']} "
            f"privacy={limits['privacy']} "
            f"read_roots={limits['read_roots_count']} "
            f"routes={','.join(limits['allowed_routes']) or 'none'} "
            f"cache_enabled={str(limits['cache_enabled']).lower()}"
        ),
    ]
    if doc.get("affected_field"):
        lines.append(f"affected_field: {doc['affected_field']}")
    if doc["capabilities"]:
        caps = ", ".join(f"{k}={v}" for k, v in sorted(doc["capabilities"].items()))
        lines.append(f"capabilities: {caps}")
    else:
        lines.append("capabilities: none")
    if doc["config_origins"]:
        origins = ", ".join(
            f"{k}={'->'.join(v)}" for k, v in sorted(doc["config_origins"].items())
        )
        lines.append(f"config_origins: {origins}")
    else:
        lines.append("config_origins: none")
    if doc["input_fingerprints"]:
        fps = ", ".join(f"{k}={v[:12]}" for k, v in sorted(doc["input_fingerprints"].items()))
        lines.append(f"input_fingerprints: {fps}")
    else:
        lines.append("input_fingerprints: none")
    lines.append(f"next_action: {doc['next_action']}")
    lines.append(f"authorization_granted: {str(doc['authorization_granted']).lower()}")
    lines.append(f"effects_occurred: {str(doc['effects_occurred']).lower()}")
    return "\n".join(lines) + "\n"
