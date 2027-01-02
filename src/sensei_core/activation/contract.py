"""Shared activation contract (`sensei.activation/1`), capability declarations, and CLI flag contract.

Keep `sensei-core` 100% independent of all four product packages. Importing this
module performs no I/O, initializes no state, and never opens credentials.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import __version__

ACTIVATION_SCHEMA = "sensei.activation/1"
DIAGNOSTIC_SCHEMA = "sensei.activation-explain/1"

MODES = ("standalone", "preview", "enabled")
PRODUCTS = ("manager-sensei", "code-sensei", "review-sensei", "qa-sensei")
ROUTE_CLASSES = ("offline", "api", "native_cli")
CAPABILITY_STATES = ("supported", "configured", "locally_verified", "unverified", "refused")

DEFAULT_MAX_CACHE_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_CACHE_AGE_SECONDS = 30 * 24 * 60 * 60

CAPABILITY_HOOKS: dict[str, tuple[str, ...]] = {
    "activation.v1": (
        "sensei_core.activation:resolve_activation",
        "sensei_core.activation:explain_activation",
        "sensei_core.activation:describe_core_build",
        "sensei_core.activation:check_compatibility",
    ),
    "envelope.v1": (
        "sensei_core.contracts:negotiate",
        "sensei_core.contracts:validate",
    ),
    "knowledge.v1": (
        "sensei_core.artifacts:create_snapshot",
        "sensei_core.artifacts:verify_snapshot",
        "sensei_core.artifacts.projection:project_graphs",
    ),
    "knowledge.managed_index.v1": (
        "sensei_core.knowledge.managed:ManagedIndex",
        "sensei_core.knowledge.managed:resolve_managed_projection",
        "sensei_core.knowledge.managed:revoke_managed_scope",
    ),
    "privacy.session.v1": (
        "sensei_core.privacy:PrivacySession",
        "sensei_core.privacy:require_clean",
    ),
    "privacy.boundary.v1": (
        "sensei_core.privacy:Boundary",
    ),
    "providers.route.v1": (
        "sensei_core.providers:Registry",
        "sensei_core.providers:Selection",
        "sensei_core.providers:resolve_route",
    ),
    "usage.reservations.v1": (
        "sensei_core.usage.budget:Reservations",
        "sensei_core.usage.budget:BudgetPolicy",
    ),
    "workspace.v1": (
        "sensei_core.workspace:doctor_workspace",
    ),
    "context.packing.v1": (
        "sensei_core.context.packing:select",
        "sensei_core.context.packing:validate",
    ),
    "context.ranking.v1": (
        "sensei_core.context:rank_evidence",
    ),
}

CORE_CAPABILITIES = tuple(sorted(CAPABILITY_HOOKS))

CLI_FLAGS = {
    "profile": {
        "flag": "--core-profile",
        "metavar": "PATH",
        "type": "path",
        "repeatable": False,
        "description": "Explicit local sensei.activation/1 operator profile JSON path.",
    },
    "mode": {
        "flag": "--core-mode",
        "choices": list(MODES),
        "repeatable": False,
        "description": "Per-invocation activation mode override (standalone, preview, enabled).",
    },
    "explain": {
        "flag": "--core-explain",
        "type": "flag",
        "paired_with": "--json",
        "description": "Emit redacted workflow readiness and refusal diagnostics with zero effects.",
    },
    "json": {
        "flag": "--json",
        "type": "flag",
        "description": "Format activation resolution or explanation as canonical JSON.",
    },
}

EXIT_CODES = {
    "ready": 0,
    "hold": 1,
    "refused": 1,
    "invalid_arguments": 2,
}

PRODUCT_EXIT_MAPPINGS = {
    "manager-sensei": {
        "ready": 0,
        "hold": 1,
        "refused": 1,
        "invalid_arguments": 2,
        "native_entries": ["initiative impact", "initiative plan"],
    },
    "code-sensei": {
        "ready": 0,
        "hold": 1,
        "refused": 1,
        "invalid_arguments": 2,
        "native_entries": ["context plan", "context explain", "context validate", "staged"],
    },
    "review-sensei": {
        "ready": 0,
        "hold": 1,
        "refused": 1,
        "invalid_arguments": 2,
        "native_entries": ["architecture-audit", "review"],
    },
    "qa-sensei": {
        "ready": 0,
        "hold": 1,
        "refused": 1,
        "invalid_arguments": 2,
        "native_entries": ["architecture retry-impact", "plan"],
    },
}

MIGRATION_TABLE = (
    {
        "previous_surface": "SENSEI_CORE_SETTINGS (F3 closed v1 settings)",
        "activation_surface": "--core-profile PATH (sensei.activation/1)",
        "compatibility": "kept_separate",
        "notes": "SENSEI_CORE_SETTINGS remains a closed v1 settings channel; activation profiles never insert keys into it.",
    },
    {
        "previous_surface": "SENSEI_DIR (workspace v1 root selector)",
        "activation_surface": "unchanged (workspace selection only)",
        "compatibility": "unchanged",
        "notes": "SENSEI_DIR stays workspace-owned and is never implicitly discovered or altered by activation.",
    },
    {
        "previous_surface": "manager-sensei initiative impact --input",
        "activation_surface": "--core-profile PATH --core-mode standalone|preview|enabled --core-explain --json",
        "compatibility": "additive_opt_in",
        "notes": "Unchanged standalone commands keep native behavior with no Core import.",
    },
    {
        "previous_surface": "code-sensei context plan|explain|validate / staged",
        "activation_surface": "--core-profile PATH --core-mode standalone|preview|enabled --core-explain --json",
        "compatibility": "additive_opt_in",
        "notes": "Full-source standalone remains default; preview performs zero reservations or edits.",
    },
    {
        "previous_surface": "review-sensei architecture-audit --knowledge-snapshot",
        "activation_surface": "--core-profile PATH --core-mode standalone|preview|enabled --core-explain --json",
        "compatibility": "additive_opt_in",
        "notes": "Independent artifact readers remain distinct from in-process Core adapters.",
    },
    {
        "previous_surface": "qa-sensei architecture retry-impact",
        "activation_surface": "--core-profile PATH --core-mode standalone|preview|enabled --core-explain --json",
        "compatibility": "additive_opt_in",
        "notes": "Standalone QA runs without Core; frozen oracles and R6 holds stay enforced.",
    },
)


@dataclass(frozen=True)
class ReasonSpec:
    code: str
    status: str
    exit_code: int
    remediation: str


REASON_CATALOG: dict[str, ReasonSpec] = {
    "ok": ReasonSpec(
        "ok",
        "ready",
        0,
        "No action required.",
    ),
    "standalone_default": ReasonSpec(
        "standalone_default",
        "ready",
        0,
        "Running in standalone mode without importing sensei-core; pass --core-mode preview or an explicit --core-profile to opt in.",
    ),
    "preview_ready": ReasonSpec(
        "preview_ready",
        "ready",
        0,
        "Preview checks passed with zero persistent effects; switch to --core-mode enabled with verified grants to execute.",
    ),
    "enabled_ready": ReasonSpec(
        "enabled_ready",
        "ready",
        0,
        "Enabled activation checks passed; product host must still verify grants, privacy boundary, and destination immediately before dispatch.",
    ),
    "core_absent": ReasonSpec(
        "core_absent",
        "hold",
        1,
        "Install the pinned compatible sensei-core wheel or run in --core-mode standalone.",
    ),
    "adapter_missing": ReasonSpec(
        "adapter_missing",
        "hold",
        1,
        "Only an offline artifact reader is available; install the matching in-process sensei-core adapter or use standalone mode.",
    ),
    "incompatible_build": ReasonSpec(
        "incompatible_build",
        "hold",
        1,
        "Installed sensei-core build failed capability digest or hook verification (same-version wrong build); install the pinned wheel.",
    ),
    "unsupported_capability": ReasonSpec(
        "unsupported_capability",
        "hold",
        1,
        "Upgrade sensei-core to a build providing all required capabilities or remove unsupported requirements.",
    ),
    "unsupported_route": ReasonSpec(
        "unsupported_route",
        "hold",
        1,
        "Select an allowed and qualified route class for this workflow (for example, offline).",
    ),
    "unverified_destination": ReasonSpec(
        "unverified_destination",
        "hold",
        1,
        "Verify and approve the target endpoint origin or executable in the host route policy before enabling.",
    ),
    "revoked_grant": ReasonSpec(
        "revoked_grant",
        "hold",
        1,
        "Obtain a freshly authorized grant from the native product authority; revoked grants cannot be reused.",
    ),
    "stale_grant": ReasonSpec(
        "stale_grant",
        "hold",
        1,
        "Refresh the grant against the current repository pins and policy digest before retrying.",
    ),
    "narrowed_grant": ReasonSpec(
        "narrowed_grant",
        "hold",
        1,
        "Re-plan or rebuild under the narrowed grant scope before executing.",
    ),
    "stale_source": ReasonSpec(
        "stale_source",
        "hold",
        1,
        "Re-pin the repository commit and tree or authorize an explicit refresh for the updated source.",
    ),
    "incomplete_coverage": ReasonSpec(
        "incomplete_coverage",
        "hold",
        1,
        "Provide complete authorized evidence and required peer pins before enabling this workflow.",
    ),
    "insufficient_budget": ReasonSpec(
        "insufficient_budget",
        "hold",
        1,
        "Approve an explicit operator budget ceiling sufficient for the operation or run in preview/standalone mode.",
    ),
    "admitted_downgrade_forbidden": ReasonSpec(
        "admitted_downgrade_forbidden",
        "refused",
        1,
        "An admitted protected job cannot be downgraded to a weaker mode; resume under original admission or start a new standalone job.",
    ),
    "non_overridable_choice": ReasonSpec(
        "non_overridable_choice",
        "refused",
        1,
        "Remove the conflicting override or explicitly permit overriding the choice in operator defaults.",
    ),
    "budget_widening_refused": ReasonSpec(
        "budget_widening_refused",
        "refused",
        1,
        "Lower the requested budget_units to stay within the operator ceiling.",
    ),
    "path_widening_refused": ReasonSpec(
        "path_widening_refused",
        "refused",
        1,
        "Restrict read_roots to directories within the operator's approved read_roots ceiling.",
    ),
    "route_widening_refused": ReasonSpec(
        "route_widening_refused",
        "refused",
        1,
        "Restrict allowed_routes to a subset of routes permitted by higher-precedence operator layers.",
    ),
    "network_widening_refused": ReasonSpec(
        "network_widening_refused",
        "refused",
        1,
        "Keep allow_network false or enable it explicitly in the operator profile ceiling.",
    ),
    "privacy_downgrade_refused": ReasonSpec(
        "privacy_downgrade_refused",
        "refused",
        1,
        "Strict privacy cannot be lowered to standard by a more specific or untrusted layer.",
    ),
    "cache_widening_refused": ReasonSpec(
        "cache_widening_refused",
        "refused",
        1,
        "Keep cache settings and retention limits within the operator ceiling.",
    ),
    "project_authority": ReasonSpec(
        "project_authority",
        "refused",
        1,
        "Untrusted project data may only narrow access; remove privileged fields or mode widening from project input.",
    ),
    "duplicate_key": ReasonSpec(
        "duplicate_key",
        "refused",
        2,
        "Remove duplicate JSON keys from the activation profile and retry.",
    ),
    "unknown_field": ReasonSpec(
        "unknown_field",
        "refused",
        2,
        "Remove unrecognized fields from the sensei.activation/1 profile.",
    ),
    "unsupported_schema": ReasonSpec(
        "unsupported_schema",
        "refused",
        2,
        "Use schema version sensei.activation/1.",
    ),
    "invalid_mode": ReasonSpec(
        "invalid_mode",
        "refused",
        2,
        "Specify one of: standalone, preview, enabled.",
    ),
    "invalid_profile": ReasonSpec(
        "invalid_profile",
        "refused",
        2,
        "Provide a valid UTF-8 JSON object conforming to sensei.activation/1 within size limits.",
    ),
    "invalid_reference": ReasonSpec(
        "invalid_reference",
        "refused",
        2,
        "Use clean relative paths within the trusted profile origin and valid opaque identifiers.",
    ),
    "ambiguous_alias": ReasonSpec(
        "ambiguous_alias",
        "refused",
        2,
        "Remove conflicting or ambiguous aliases and switches; specify each flag at most once.",
    ),
    "credential_field_forbidden": ReasonSpec(
        "credential_field_forbidden",
        "refused",
        2,
        "Never store credentials or secrets in an activation profile; resolve credentials via the product host.",
    ),
    "unreadable_profile": ReasonSpec(
        "unreadable_profile",
        "refused",
        1,
        "Ensure --core-profile points to an existing readable regular UTF-8 JSON file.",
    ),
    "invalid_product": ReasonSpec(
        "invalid_product",
        "refused",
        2,
        "Specify one of: manager-sensei, code-sensei, review-sensei, qa-sensei.",
    ),
    "invalid_workflow": ReasonSpec(
        "invalid_workflow",
        "refused",
        2,
        "Specify a valid lowercase workflow identifier.",
    ),
    "invalid_route_class": ReasonSpec(
        "invalid_route_class",
        "refused",
        2,
        "Specify a valid route class: offline, api, or native_cli.",
    ),
}

_IDENTIFIER = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    ).encode("ascii")


def canonical_digest(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


@dataclass(frozen=True)
class BuildDescriptor:
    distribution: str
    version: str
    capabilities: tuple[str, ...]
    capability_digest: str
    adapter_kind: str = "in_process"
    hooks_verified: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "distribution": self.distribution,
            "version": self.version,
            "capabilities": list(self.capabilities),
            "capability_digest": self.capability_digest,
            "adapter_kind": self.adapter_kind,
            "hooks_verified": self.hooks_verified,
        }


@dataclass(frozen=True)
class CompatibilityResult:
    status: str  # "compatible" | "absent" | "incompatible" | "not_required"
    reason_code: str
    adapter_kind: str
    hooks_verified: bool
    core_version: str | None
    capability_digest: str | None
    missing_capabilities: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reason_code": self.reason_code,
            "adapter_kind": self.adapter_kind,
            "hooks_verified": self.hooks_verified,
            "core_version": self.core_version,
            "capability_digest": self.capability_digest,
            "missing_capabilities": list(self.missing_capabilities),
        }


@dataclass(frozen=True)
class AllowedEffects:
    import_core: bool = False
    network: bool = False
    model_dispatch: bool = False
    tool_execution: bool = False
    workspace_write: bool = False
    journal_mutation: bool = False
    cache_publication: bool = False
    budget_reservation: bool = False
    approval_or_publish: bool = False

    def to_dict(self) -> dict[str, bool]:
        return {
            "import_core": self.import_core,
            "network": self.network,
            "model_dispatch": self.model_dispatch,
            "tool_execution": self.tool_execution,
            "workspace_write": self.workspace_write,
            "journal_mutation": self.journal_mutation,
            "cache_publication": self.cache_publication,
            "budget_reservation": self.budget_reservation,
            "approval_or_publish": self.approval_or_publish,
        }


@dataclass(frozen=True, repr=False)
class ResolvedLimits:
    allow_network: bool = False
    budget_units: int = 0
    privacy: str = "standard"
    read_roots: tuple[Path, ...] = ()
    allowed_routes: tuple[str, ...] = ("offline",)
    cache_enabled: bool = False
    max_cache_bytes: int = DEFAULT_MAX_CACHE_BYTES
    max_cache_age_seconds: int = DEFAULT_MAX_CACHE_AGE_SECONDS
    required_protections: tuple[str, ...] = ()

    def public_dict(self) -> dict[str, Any]:
        return {
            "allow_network": self.allow_network,
            "budget_units": self.budget_units,
            "privacy": self.privacy,
            "read_roots_count": len(self.read_roots),
            "allowed_routes": list(self.allowed_routes),
            "cache_enabled": self.cache_enabled,
            "max_cache_bytes": self.max_cache_bytes,
            "max_cache_age_seconds": self.max_cache_age_seconds,
            "required_protections": list(self.required_protections),
        }


@dataclass(frozen=True, repr=False)
class ActivationRequest:
    product: str
    workflow: str
    route_class: str = "offline"
    requested_mode: str | None = None
    profile_path: str | Path | None = None
    profile_document: dict[str, Any] | None = None
    project_restrictions: dict[str, Any] | None = None
    native_limits: dict[str, Any] | None = None
    invocation_limits: dict[str, Any] | None = None
    required_capabilities: tuple[str, ...] = ()
    optional_capabilities: tuple[str, ...] = ()
    admitted_mode: str | None = None
    grant_state: str = "unspecified"
    source_state: str = "unspecified"
    destination_state: str = "unspecified"
    budget_state: str = "unspecified"
    cache_decision: str = "none"
    coverage: str = "unknown"
    input_fingerprints: tuple[tuple[str, str], ...] = ()
    build: BuildDescriptor | None = None
    expected_capability_digest: str | None = None
    require_in_process: bool = True
    base: str | Path | None = None


@dataclass(frozen=True, repr=False)
class ActivationResolution:
    schema: str
    product: str
    workflow: str
    route_class: str
    requested_mode: str
    effective_mode: str
    status: str
    reason_code: str
    remediation: str
    exit_code: int
    allowed_effects: AllowedEffects
    limits: ResolvedLimits
    origins: tuple[tuple[str, tuple[str, ...]], ...]
    compatibility: CompatibilityResult
    capability_states: tuple[tuple[str, str], ...]
    input_fingerprints: tuple[tuple[str, str], ...]
    coverage: str
    cache_decision: str
    budget_state: str
    profile_digest: str | None
    resolved_references: tuple[tuple[str, Path], ...] = ()
    effects_occurred: bool = False

    def public_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "product": self.product,
            "workflow": self.workflow,
            "route_class": self.route_class,
            "requested_mode": self.requested_mode,
            "effective_mode": self.effective_mode,
            "status": self.status,
            "reason_code": self.reason_code,
            "remediation": self.remediation,
            "exit_code": self.exit_code,
            "allowed_effects": self.allowed_effects.to_dict(),
            "effective_limits": self.limits.public_dict(),
            "config_origins": {k: list(v) for k, v in self.origins},
            "adapter_compatibility": self.compatibility.to_dict(),
            "capabilities": dict(self.capability_states),
            "input_fingerprints": dict(self.input_fingerprints),
            "coverage": self.coverage,
            "cache_decision": self.cache_decision,
            "budget_state": self.budget_state,
            "profile_digest": self.profile_digest,
            "references_count": len(self.resolved_references),
            "authorization_granted": False,
            "effects_occurred": False,
        }


def _verify_hooks(capabilities: tuple[str, ...]) -> bool:
    for cap in capabilities:
        hooks = CAPABILITY_HOOKS.get(cap)
        if not hooks:
            return False
        for spec in hooks:
            module_name, _, attr = spec.partition(":")
            try:
                module = importlib.import_module(module_name)
                target = getattr(module, attr)
            except (ImportError, AttributeError):
                return False
            if target is None:
                return False
    return True


def compute_capability_digest(
    *,
    distribution: str = "sensei-core",
    version: str = __version__,
    capabilities: tuple[str, ...] = CORE_CAPABILITIES,
    hooks: dict[str, tuple[str, ...]] | None = None,
) -> str:
    hook_map = CAPABILITY_HOOKS if hooks is None else hooks
    payload = {
        "distribution": distribution,
        "version": version,
        "capabilities": sorted(capabilities),
        "hooks": {cap: list(hook_map.get(cap, ())) for cap in sorted(capabilities)},
    }
    return canonical_digest(payload)


def describe_core_build(*, verify_hooks: bool = True) -> BuildDescriptor:
    """Inspect the active sensei-core build and compute its capability digest."""
    verified = _verify_hooks(CORE_CAPABILITIES) if verify_hooks else True
    digest = compute_capability_digest(
        distribution="sensei-core",
        version=__version__,
        capabilities=CORE_CAPABILITIES,
        hooks=CAPABILITY_HOOKS,
    )
    return BuildDescriptor(
        distribution="sensei-core",
        version=__version__,
        capabilities=CORE_CAPABILITIES,
        capability_digest=digest,
        adapter_kind="in_process",
        hooks_verified=verified,
    )


def check_compatibility(
    required_capabilities: tuple[str, ...] = (),
    *,
    build: BuildDescriptor | None = None,
    expected_capability_digest: str | None = None,
    require_in_process: bool = True,
) -> CompatibilityResult:
    """Validate build presence, adapter kind, capability digest, and required capabilities."""
    if build is None or build.adapter_kind == "absent":
        return CompatibilityResult(
            status="absent",
            reason_code="core_absent",
            adapter_kind="absent",
            hooks_verified=False,
            core_version=None,
            capability_digest=None,
            missing_capabilities=tuple(sorted(set(required_capabilities))),
        )
    if require_in_process and build.adapter_kind != "in_process":
        return CompatibilityResult(
            status="incompatible",
            reason_code="adapter_missing",
            adapter_kind=build.adapter_kind,
            hooks_verified=build.hooks_verified,
            core_version=build.version,
            capability_digest=build.capability_digest,
            missing_capabilities=tuple(sorted(set(required_capabilities))),
        )
    if not build.hooks_verified or (
        expected_capability_digest is not None
        and build.capability_digest != expected_capability_digest
    ):
        return CompatibilityResult(
            status="incompatible",
            reason_code="incompatible_build",
            adapter_kind=build.adapter_kind,
            hooks_verified=build.hooks_verified,
            core_version=build.version,
            capability_digest=build.capability_digest,
            missing_capabilities=(),
        )
    available = set(build.capabilities)
    missing = tuple(sorted(cap for cap in set(required_capabilities) if cap not in available))
    if missing:
        return CompatibilityResult(
            status="incompatible",
            reason_code="unsupported_capability",
            adapter_kind=build.adapter_kind,
            hooks_verified=build.hooks_verified,
            core_version=build.version,
            capability_digest=build.capability_digest,
            missing_capabilities=missing,
        )
    return CompatibilityResult(
        status="compatible",
        reason_code="ok",
        adapter_kind=build.adapter_kind,
        hooks_verified=build.hooks_verified,
        core_version=build.version,
        capability_digest=build.capability_digest,
        missing_capabilities=(),
    )


def allowed_effects_for(
    effective_mode: str,
    *,
    status: str,
    limits: ResolvedLimits,
    route_class: str,
) -> AllowedEffects:
    """Compute bounded Core-permitted effects. Never grants approval/publication authority."""
    if status != "ready":
        return AllowedEffects()
    if effective_mode == "standalone":
        return AllowedEffects(import_core=False)
    if effective_mode == "preview":
        return AllowedEffects(import_core=True)
    if effective_mode == "enabled":
        route_allowed = route_class in limits.allowed_routes
        uses_network = route_allowed and limits.allow_network and route_class == "api"
        can_reserve = route_allowed and limits.budget_units > 0 and route_class != "offline"
        can_dispatch = route_allowed and can_reserve and (
            (route_class == "api" and limits.allow_network) or route_class == "native_cli"
        )
        return AllowedEffects(
            import_core=True,
            network=uses_network,
            model_dispatch=can_dispatch,
            tool_execution=False,
            workspace_write=False,
            journal_mutation=False,
            cache_publication=limits.cache_enabled,
            budget_reservation=can_reserve,
            approval_or_publish=False,
        )
    return AllowedEffects()


def parse_activation_flags(argv: list[str] | tuple[str, ...]) -> tuple[dict[str, Any], list[str]]:
    """Parse shared `--core-profile`, `--core-mode`, `--core-explain`, `--json` flags.

    Product CLIs may mirror this exact contract without importing sensei-core on
    standalone invocations. Rejects duplicate `--core-profile` or `--core-mode`,
    ambiguous abbreviations, and invalid modes with ValueError(reason_code).
    """
    profile: str | None = None
    mode: str | None = None
    explain = False
    as_json = False
    remaining: list[str] = []
    idx = 0
    items = list(argv)
    while idx < len(items):
        token = items[idx]
        if token == "--":
            remaining.extend(items[idx:])
            break
        if token == "--core-profile" or token.startswith("--core-profile="):
            if profile is not None:
                raise ValueError("ambiguous_alias")
            if "=" in token:
                value = token.split("=", 1)[1]
            else:
                if idx + 1 >= len(items):
                    raise ValueError("invalid_profile")
                idx += 1
                value = items[idx]
            if not value.strip():
                raise ValueError("invalid_profile")
            profile = value
        elif token == "--core-mode" or token.startswith("--core-mode="):
            if mode is not None:
                raise ValueError("ambiguous_alias")
            if "=" in token:
                value = token.split("=", 1)[1]
            else:
                if idx + 1 >= len(items):
                    raise ValueError("invalid_mode")
                idx += 1
                value = items[idx]
            if value not in MODES:
                raise ValueError("invalid_mode")
            mode = value
        elif token == "--core-explain":
            explain = True
        elif token == "--json":
            as_json = True
            remaining.append(token)
        elif token.startswith("--core-"):
            raise ValueError("ambiguous_alias")
        else:
            remaining.append(token)
        idx += 1
    return (
        {
            "core_profile": profile,
            "core_mode": mode,
            "core_explain": explain,
            "json": as_json,
        },
        remaining,
    )


def validate_identifier(value: str, reason: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise ValueError(reason)
    return value
