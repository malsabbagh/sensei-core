"""Local activation profile validation, precedence resolution, and ceiling enforcement (EN-02)."""

from __future__ import annotations

import json
import re
import stat
from importlib.resources import files
from pathlib import Path
from typing import Any

from .contract import (
    ACTIVATION_SCHEMA,
    CORE_CAPABILITIES,
    DEFAULT_MAX_CACHE_AGE_SECONDS,
    DEFAULT_MAX_CACHE_BYTES,
    MODES,
    PRODUCTS,
    REASON_CATALOG,
    ROUTE_CLASSES,
    ActivationRequest,
    ActivationResolution,
    AllowedEffects,
    CompatibilityResult,
    ResolvedLimits,
    allowed_effects_for,
    canonical_digest,
    check_compatibility,
    describe_core_build,
    validate_identifier,
)

_MAX_BYTES = 65_536
_MAX_ROOTS = 64
_MAX_REFS = 32
_MAX_WORKFLOWS = 64
_MAX_CAPABILITIES = 32
_MAX_PROTECTIONS = 32
_MODE_RANK = {"standalone": 0, "preview": 1, "enabled": 2}
_CAPABILITY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_PROTECTION_RE = re.compile(r"^[a-z][a-z0-9._-]{0,63}$")
_FORBIDDEN_CREDENTIAL_KEYS = frozenset({
    "api_key",
    "apikey",
    "token",
    "access_token",
    "auth_token",
    "secret",
    "secret_key",
    "password",
    "passwd",
    "credential",
    "credentials",
    "credential_value",
    "private_key",
    "bearer",
    "authorization",
})
_TOP_KEYS = frozenset({"schema", "defaults", "references", "products"})
_DEFAULTS_KEYS = frozenset({
    "mode", "overridable", "limits", "required_protections", "capabilities",
})
_PRODUCT_KEYS = frozenset({
    "mode", "limits", "required_protections", "capabilities", "references", "workflows",
})
_WORKFLOW_KEYS = frozenset({
    "mode", "limits", "required_protections", "capabilities", "references",
})
_LIMIT_KEYS = frozenset({
    "allow_network",
    "budget_units",
    "privacy",
    "read_roots",
    "allowed_routes",
    "cache_enabled",
    "max_cache_bytes",
    "max_cache_age_seconds",
})
_PROJECT_KEYS = frozenset({"mode", "limits", "required_protections"})
_NATIVE_KEYS = frozenset({"limits", "required_protections"})
_INVOCATION_LIMIT_KEYS = _LIMIT_KEYS | {"required_protections"}


class ActivationError(ValueError):
    """Safe public activation error. Never echoes user input, paths, or secrets."""

    def __init__(self, reason_code: str, *, field: str | None = None):
        spec = REASON_CATALOG.get(reason_code) or REASON_CATALOG["invalid_profile"]
        self.reason_code = spec.code
        self.status = spec.status
        self.exit_code = spec.exit_code
        self.remediation = spec.remediation
        self.field = field
        super().__init__(self.reason_code)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ActivationError("duplicate_key", field="profile")
        if key.lower() in _FORBIDDEN_CREDENTIAL_KEYS:
            raise ActivationError("credential_field_forbidden", field="profile")
        obj[key] = value
    return obj


def _reject_number(_token: str) -> None:
    raise ActivationError("invalid_profile")


def _parse_json_bytes(raw: bytes) -> dict[str, Any]:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > _MAX_BYTES:
        raise ActivationError("invalid_profile")
    try:
        text = raw.decode("utf-8")
        if text.startswith("\ufeff"):
            raise ActivationError("invalid_profile")
        doc = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
    except ActivationError:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise ActivationError("invalid_profile") from None
    if not isinstance(doc, dict):
        raise ActivationError("invalid_profile")
    return doc


def _scan_forbidden_keys(obj: Any) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise ActivationError("invalid_profile")
            if key.lower() in _FORBIDDEN_CREDENTIAL_KEYS:
                raise ActivationError("credential_field_forbidden")
            _scan_forbidden_keys(value)
    elif isinstance(obj, list):
        for item in obj:
            _scan_forbidden_keys(item)


def _safe_path(value: Any, origin: Path, *, must_stay_within_origin: bool = False) -> Path:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 4096
        or any(ord(ch) < 32 for ch in value)
        or "\x00" in value
    ):
        raise ActivationError("invalid_reference")
    if value.startswith("~"):
        raise ActivationError("invalid_reference")
    try:
        value.encode("utf-8")
        candidate = Path(value)
        if must_stay_within_origin:
            if candidate.is_absolute() or ".." in candidate.parts:
                raise ActivationError("invalid_reference")
            resolved_origin = origin.resolve()
            resolved = (resolved_origin / candidate).resolve()
            if not resolved.is_relative_to(resolved_origin):
                raise ActivationError("invalid_reference")
            return resolved
        return (origin / candidate).resolve()
    except ActivationError:
        raise
    except (OSError, RuntimeError, ValueError):
        raise ActivationError("invalid_reference") from None


def _minimal_roots(roots: list[Path] | tuple[Path, ...]) -> tuple[Path, ...]:
    unique = set(roots)
    return tuple(sorted(root for root in unique if not any(parent in unique for parent in root.parents)))


def _validate_mode(value: Any) -> str:
    if not isinstance(value, str) or value not in MODES:
        raise ActivationError("invalid_mode", field="mode")
    return value


def _validate_string_list(
    value: Any,
    *,
    pattern: re.Pattern[str] | None = None,
    allowed: tuple[str, ...] | None = None,
    max_items: int,
    reason: str = "invalid_profile",
    field: str | None = None,
) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > max_items:
        raise ActivationError(reason, field=field)
    seen: set[str] = set()
    out: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ActivationError(reason, field=field)
        if pattern is not None and not pattern.fullmatch(item):
            raise ActivationError(reason, field=field)
        if allowed is not None and item not in allowed:
            raise ActivationError(reason, field=field)
        if item in seen:
            raise ActivationError("ambiguous_alias", field=field)
        seen.add(item)
        out.append(item)
    return tuple(out)


def _validate_limits(raw: Any, origin: Path, *, allow_empty: bool = True) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ActivationError("invalid_profile", field="limits")
    unknown = raw.keys() - _LIMIT_KEYS
    if unknown:
        raise ActivationError("unknown_field", field="limits")
    if not allow_empty and not raw:
        raise ActivationError("invalid_profile", field="limits")
    parsed: dict[str, Any] = {}
    if "allow_network" in raw:
        if type(raw["allow_network"]) is not bool:
            raise ActivationError("invalid_profile", field="allow_network")
        parsed["allow_network"] = raw["allow_network"]
    if "budget_units" in raw:
        cap = raw["budget_units"]
        if type(cap) is not int or not 0 <= cap <= 2**53 - 1:
            raise ActivationError("invalid_profile", field="budget_units")
        parsed["budget_units"] = cap
    if "privacy" in raw:
        if raw["privacy"] not in ("standard", "strict"):
            raise ActivationError("invalid_profile", field="privacy")
        parsed["privacy"] = raw["privacy"]
    if "read_roots" in raw:
        roots = raw["read_roots"]
        if not isinstance(roots, list) or len(roots) > _MAX_ROOTS:
            raise ActivationError("invalid_profile", field="read_roots")
        parsed["read_roots"] = _minimal_roots([_safe_path(p, origin) for p in roots])
    if "allowed_routes" in raw:
        routes = _validate_string_list(
            raw["allowed_routes"],
            allowed=ROUTE_CLASSES,
            max_items=len(ROUTE_CLASSES),
            reason="invalid_route_class",
            field="allowed_routes",
        )
        parsed["allowed_routes"] = tuple(sorted(routes))
    if "cache_enabled" in raw:
        if type(raw["cache_enabled"]) is not bool:
            raise ActivationError("invalid_profile", field="cache_enabled")
        parsed["cache_enabled"] = raw["cache_enabled"]
    if "max_cache_bytes" in raw:
        cap = raw["max_cache_bytes"]
        if type(cap) is not int or not 0 <= cap <= DEFAULT_MAX_CACHE_BYTES:
            raise ActivationError("invalid_profile", field="max_cache_bytes")
        parsed["max_cache_bytes"] = cap
    if "max_cache_age_seconds" in raw:
        age = raw["max_cache_age_seconds"]
        if type(age) is not int or not 0 <= age <= DEFAULT_MAX_CACHE_AGE_SECONDS:
            raise ActivationError("invalid_profile", field="max_cache_age_seconds")
        parsed["max_cache_age_seconds"] = age
    return parsed


def _validate_references(raw: Any, origin: Path) -> dict[str, Path]:
    if not isinstance(raw, dict) or len(raw) > _MAX_REFS:
        raise ActivationError("invalid_reference", field="references")
    out: dict[str, Path] = {}
    for alias, target in raw.items():
        if not isinstance(alias, str) or not _PROTECTION_RE.fullmatch(alias):
            raise ActivationError("invalid_reference", field="references")
        if alias.lower() in _FORBIDDEN_CREDENTIAL_KEYS:
            raise ActivationError("credential_field_forbidden", field="references")
        out[alias] = _safe_path(target, origin, must_stay_within_origin=True)
    return out


def _validate_layer(raw: Any, *, allowed_keys: frozenset[str], origin: Path, require_mode: bool = False) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ActivationError("invalid_profile")
    if raw.keys() - allowed_keys:
        raise ActivationError("unknown_field")
    if require_mode and "mode" not in raw:
        raise ActivationError("invalid_profile", field="mode")
    layer: dict[str, Any] = {}
    if "mode" in raw:
        layer["mode"] = _validate_mode(raw["mode"])
    if "overridable" in raw:
        layer["overridable"] = _validate_string_list(
            raw["overridable"],
            allowed=("mode",),
            max_items=8,
            reason="invalid_profile",
            field="overridable",
        )
    if "limits" in raw:
        layer["limits"] = _validate_limits(raw["limits"], origin)
    if "required_protections" in raw:
        layer["required_protections"] = _validate_string_list(
            raw["required_protections"],
            pattern=_PROTECTION_RE,
            max_items=_MAX_PROTECTIONS,
            reason="invalid_profile",
            field="required_protections",
        )
    if "capabilities" in raw:
        layer["capabilities"] = _validate_string_list(
            raw["capabilities"],
            pattern=_CAPABILITY_RE,
            max_items=_MAX_CAPABILITIES,
            reason="invalid_profile",
            field="capabilities",
        )
    if "references" in raw:
        layer["references"] = _validate_references(raw["references"], origin)
    if "workflows" in raw:
        workflows_raw = raw["workflows"]
        if not isinstance(workflows_raw, dict) or len(workflows_raw) > _MAX_WORKFLOWS:
            raise ActivationError("invalid_profile", field="workflows")
        parsed_wf: dict[str, dict[str, Any]] = {}
        for wf_name, wf_body in workflows_raw.items():
            try:
                validate_identifier(wf_name, "invalid_workflow")
            except ValueError:
                raise ActivationError("invalid_workflow", field="workflows") from None
            parsed_wf[wf_name] = _validate_layer(wf_body, allowed_keys=_WORKFLOW_KEYS, origin=origin)
        layer["workflows"] = parsed_wf
    return layer


def validate_profile_document(document: dict[str, Any], *, origin: Path) -> tuple[dict[str, Any], str]:
    """Validate a decoded `sensei.activation/1` profile document against its origin."""
    if not isinstance(document, dict):
        raise ActivationError("invalid_profile")
    _scan_forbidden_keys(document)
    if "schema" not in document:
        raise ActivationError("unsupported_schema", field="schema")
    if document["schema"] != ACTIVATION_SCHEMA:
        raise ActivationError("unsupported_schema", field="schema")
    if document.keys() - _TOP_KEYS:
        raise ActivationError("unknown_field")
    if "defaults" not in document:
        raise ActivationError("invalid_profile", field="defaults")

    defaults = _validate_layer(
        document["defaults"], allowed_keys=_DEFAULTS_KEYS, origin=origin, require_mode=True
    )
    references = (
        _validate_references(document["references"], origin) if "references" in document else {}
    )
    products: dict[str, dict[str, Any]] = {}
    if "products" in document:
        raw_products = document["products"]
        if not isinstance(raw_products, dict):
            raise ActivationError("invalid_profile", field="products")
        for prod_name, prod_body in raw_products.items():
            if prod_name not in PRODUCTS:
                raise ActivationError("unknown_field", field="products")
            products[prod_name] = _validate_layer(
                prod_body, allowed_keys=_PRODUCT_KEYS, origin=origin
            )
    normalized = {
        "schema": ACTIVATION_SCHEMA,
        "defaults": defaults,
        "references": references,
        "products": products,
    }
    return normalized, canonical_digest(document)


def load_profile(path: str | Path, *, base: str | Path | None = None) -> tuple[dict[str, Any], Path, str]:
    """Load and validate an explicit local operator profile JSON file."""
    if not isinstance(path, (str, Path)):
        raise ActivationError("unreadable_profile", field="profile")
    try:
        base_dir = Path.cwd() if base is None else Path(base).resolve()
    except OSError:
        raise ActivationError("unreadable_profile", field="profile") from None
    resolved = _safe_path(str(path), base_dir)
    try:
        info = resolved.stat()
        if not stat.S_ISREG(info.st_mode):
            raise ActivationError("unreadable_profile", field="profile")
        with resolved.open("rb") as stream:
            raw = stream.read(_MAX_BYTES + 1)
    except ActivationError:
        raise
    except OSError:
        raise ActivationError("unreadable_profile", field="profile") from None
    doc = _parse_json_bytes(raw)
    parsed, digest = validate_profile_document(doc, origin=resolved.parent)
    return parsed, resolved.parent, digest


def load_example_profile(name: str) -> dict[str, Any]:
    """Load a packaged minimal valid activation profile by product or 'mixed'."""
    if name not in (*PRODUCTS, "mixed"):
        raise ActivationError("invalid_profile")
    raw = files(__package__).joinpath("profiles", f"{name}.json").read_bytes()
    return _parse_json_bytes(raw)


def _paths_within(candidate: tuple[Path, ...], ceiling: tuple[Path, ...]) -> bool:
    return all(any(path.is_relative_to(allowed) for allowed in ceiling) for path in candidate)


def _intersect_roots(left: tuple[Path, ...], right: tuple[Path, ...]) -> tuple[Path, ...]:
    return _minimal_roots([
        child
        for a in left
        for b in right
        for child, parent in ((a, b), (b, a))
        if child.is_relative_to(parent)
    ])


def _apply_limits(
    state: dict[str, Any],
    sources: dict[str, list[str]],
    limits: dict[str, Any],
    source_name: str,
    *,
    is_untrusted_or_native: bool,
) -> None:
    for key, value in limits.items():
        previous = state[key]
        if key == "budget_units":
            if previous is None:
                if is_untrusted_or_native:
                    if value > 0:
                        raise ActivationError("budget_widening_refused", field="budget_units")
                    state[key] = 0
                else:
                    state[key] = value
            else:
                if value > previous:
                    raise ActivationError("budget_widening_refused", field="budget_units")
                state[key] = min(previous, value)
            sources[key].append(source_name)
        elif key == "allow_network":
            if previous is None:
                if is_untrusted_or_native:
                    if value is True:
                        raise ActivationError("network_widening_refused", field="allow_network")
                    state[key] = False
                else:
                    state[key] = value
            else:
                if previous is False and value is True:
                    raise ActivationError("network_widening_refused", field="allow_network")
                state[key] = previous and value
            sources[key].append(source_name)
        elif key == "privacy":
            if previous == "strict" and value == "standard":
                raise ActivationError("privacy_downgrade_refused", field="privacy")
            state[key] = "strict" if "strict" in (previous, value) else "standard"
            sources[key].append(source_name)
        elif key == "read_roots":
            if previous is None:
                if is_untrusted_or_native:
                    if value:
                        raise ActivationError("path_widening_refused", field="read_roots")
                    state[key] = ()
                else:
                    state[key] = value
            else:
                if not _paths_within(value, previous):
                    raise ActivationError("path_widening_refused", field="read_roots")
                state[key] = _intersect_roots(previous, value)
            sources[key].append(source_name)
        elif key == "allowed_routes":
            if previous is None:
                if is_untrusted_or_native:
                    if not set(value) <= {"offline"}:
                        raise ActivationError("route_widening_refused", field="allowed_routes")
                    state[key] = tuple(sorted(set(value) & {"offline"}))
                else:
                    state[key] = value
            else:
                if not set(value) <= set(previous):
                    raise ActivationError("route_widening_refused", field="allowed_routes")
                state[key] = tuple(sorted(set(previous) & set(value)))
            sources[key].append(source_name)
        elif key == "cache_enabled":
            if previous is None:
                if is_untrusted_or_native:
                    if value is True:
                        raise ActivationError("cache_widening_refused", field="cache_enabled")
                    state[key] = False
                else:
                    state[key] = value
            else:
                if previous is False and value is True:
                    raise ActivationError("cache_widening_refused", field="cache_enabled")
                state[key] = previous and value
            sources[key].append(source_name)
        elif key in ("max_cache_bytes", "max_cache_age_seconds"):
            if previous is None:
                if is_untrusted_or_native:
                    if value > 0:
                        raise ActivationError("cache_widening_refused", field=key)
                    state[key] = 0
                else:
                    state[key] = value
            else:
                if value > previous:
                    raise ActivationError("cache_widening_refused", field=key)
                state[key] = min(previous, value)
            sources[key].append(source_name)


def _merge_references(resolved_refs: dict[str, Path], incoming: dict[str, Path]) -> None:
    for alias, target in incoming.items():
        if alias in resolved_refs and resolved_refs[alias] != target:
            raise ActivationError("ambiguous_alias", field="references")
        resolved_refs[alias] = target


def _finalize_resolution(
    request: ActivationRequest,
    *,
    requested_mode: str,
    effective_mode: str,
    status: str,
    reason_code: str,
    limits: ResolvedLimits,
    origins: dict[str, list[str]],
    compatibility: CompatibilityResult,
    capability_states: dict[str, str],
    fingerprints: dict[str, str],
    profile_digest: str | None,
    resolved_references: dict[str, Path],
) -> ActivationResolution:
    spec = REASON_CATALOG.get(reason_code) or REASON_CATALOG["invalid_profile"]
    effects = allowed_effects_for(
        effective_mode,
        status=status,
        limits=limits,
        route_class=request.route_class,
    )
    budget_state = request.budget_state
    if budget_state == "unspecified":
        budget_state = "zero" if limits.budget_units == 0 else "configured"
    return ActivationResolution(
        schema=ACTIVATION_SCHEMA,
        product=request.product,
        workflow=request.workflow,
        route_class=request.route_class,
        requested_mode=requested_mode,
        effective_mode=effective_mode,
        status=status,
        reason_code=spec.code,
        remediation=spec.remediation,
        exit_code=spec.exit_code,
        allowed_effects=effects,
        limits=limits,
        origins=tuple((k, tuple(v or ["default"])) for k, v in sorted(origins.items())),
        compatibility=compatibility,
        capability_states=tuple(sorted(capability_states.items())),
        input_fingerprints=tuple(sorted(fingerprints.items())),
        coverage=request.coverage,
        cache_decision=request.cache_decision,
        budget_state=budget_state,
        profile_digest=profile_digest,
        resolved_references=tuple(sorted(resolved_references.items())),
        effects_occurred=False,
    )


def resolve_activation(request: ActivationRequest) -> ActivationResolution:
    """Resolve activation mode, stricter operator limits, and readiness checks with zero side effects."""
    if request.product not in PRODUCTS:
        raise ActivationError("invalid_product", field="product")
    try:
        validate_identifier(request.workflow, "invalid_workflow")
    except ValueError:
        raise ActivationError("invalid_workflow", field="workflow") from None
    if request.route_class not in ROUTE_CLASSES:
        raise ActivationError("invalid_route_class", field="route_class")
    if request.requested_mode is not None and request.requested_mode not in MODES:
        raise ActivationError("invalid_mode", field="mode")
    if request.admitted_mode is not None and request.admitted_mode not in MODES:
        raise ActivationError("invalid_mode", field="admitted_mode")
    if request.profile_path is not None and request.profile_document is not None:
        raise ActivationError("ambiguous_alias", field="profile")

    try:
        base_dir = Path.cwd() if request.base is None else Path(request.base).resolve()
    except OSError:
        raise ActivationError("invalid_reference", field="base") from None

    profile_data: dict[str, Any] | None = None
    profile_origin = base_dir
    profile_digest: str | None = None
    if request.profile_path is not None:
        profile_data, profile_origin, profile_digest = load_profile(
            request.profile_path, base=base_dir
        )
    elif request.profile_document is not None:
        profile_data, profile_digest = validate_profile_document(
            request.profile_document, origin=base_dir
        )

    fingerprints: dict[str, str] = dict(request.input_fingerprints)
    if profile_digest is not None:
        fingerprints["profile"] = profile_digest

    limit_state: dict[str, Any] = dict.fromkeys(_LIMIT_KEYS)
    sources: dict[str, list[str]] = {
        "mode": ["default"],
        "required_protections": [],
        **{key: [] for key in _LIMIT_KEYS},
    }
    protections: set[str] = set()
    profile_caps: list[str] = []
    resolved_refs: dict[str, Path] = {}

    effective_mode = "standalone"
    overridable = ("mode",)

    # 1. Operator profile defaults -> product -> workflow
    if profile_data is not None:
        defaults_layer = profile_data["defaults"]
        effective_mode = defaults_layer["mode"]
        sources["mode"] = ["profile.defaults"]
        overridable = defaults_layer.get("overridable", ("mode",))
        if "limits" in defaults_layer:
            _apply_limits(
                limit_state,
                sources,
                defaults_layer["limits"],
                "profile.defaults",
                is_untrusted_or_native=False,
            )
        if "required_protections" in defaults_layer:
            protections.update(defaults_layer["required_protections"])
            sources["required_protections"].append("profile.defaults")
        profile_caps.extend(defaults_layer.get("capabilities", ()))
        _merge_references(resolved_refs, profile_data.get("references", {}))

        product_layer = profile_data["products"].get(request.product)
        if product_layer is not None:
            if "mode" in product_layer:
                if product_layer["mode"] != effective_mode and "mode" not in overridable:
                    raise ActivationError("non_overridable_choice", field="mode")
                effective_mode = product_layer["mode"]
                sources["mode"] = ["profile.product"]
            if "limits" in product_layer:
                _apply_limits(
                    limit_state,
                    sources,
                    product_layer["limits"],
                    "profile.product",
                    is_untrusted_or_native=False,
                )
            if "required_protections" in product_layer:
                protections.update(product_layer["required_protections"])
                sources["required_protections"].append("profile.product")
            profile_caps.extend(product_layer.get("capabilities", ()))
            _merge_references(resolved_refs, product_layer.get("references", {}))

            workflow_layer = product_layer.get("workflows", {}).get(request.workflow)
            if workflow_layer is not None:
                if "mode" in workflow_layer:
                    if workflow_layer["mode"] != effective_mode and "mode" not in overridable:
                        raise ActivationError("non_overridable_choice", field="mode")
                    effective_mode = workflow_layer["mode"]
                    sources["mode"] = ["profile.workflow"]
                if "limits" in workflow_layer:
                    _apply_limits(
                        limit_state,
                        sources,
                        workflow_layer["limits"],
                        "profile.workflow",
                        is_untrusted_or_native=False,
                    )
                if "required_protections" in workflow_layer:
                    protections.update(workflow_layer["required_protections"])
                    sources["required_protections"].append("profile.workflow")
                profile_caps.extend(workflow_layer.get("capabilities", ()))
                _merge_references(resolved_refs, workflow_layer.get("references", {}))

    # 2. Explicit invocation layer
    if request.requested_mode is not None:
        if request.requested_mode != effective_mode and "mode" not in overridable:
            raise ActivationError("non_overridable_choice", field="mode")
        effective_mode = request.requested_mode
        sources["mode"] = ["invocation"]

    if request.invocation_limits is not None:
        if not isinstance(request.invocation_limits, dict):
            raise ActivationError("invalid_profile", field="invocation_limits")
        _scan_forbidden_keys(request.invocation_limits)
        if request.invocation_limits.keys() - _INVOCATION_LIMIT_KEYS:
            raise ActivationError("unknown_field", field="invocation_limits")
        inv_limits = {k: v for k, v in request.invocation_limits.items() if k in _LIMIT_KEYS}
        if inv_limits:
            _apply_limits(
                limit_state,
                sources,
                _validate_limits(inv_limits, base_dir),
                "invocation",
                is_untrusted_or_native=False,
            )
        if "required_protections" in request.invocation_limits:
            inv_prots = _validate_string_list(
                request.invocation_limits["required_protections"],
                pattern=_PROTECTION_RE,
                max_items=_MAX_PROTECTIONS,
                reason="invalid_profile",
                field="required_protections",
            )
            protections.update(inv_prots)
            sources["required_protections"].append("invocation")

    # Capture trusted mode before applying untrusted project/native narrowing layers.
    trusted_mode = effective_mode

    # Apply offline, zero-budget, standard-privacy defaults before untrusted project/native narrowing.
    # When a trusted layer enabled caching without explicit retention ceilings, pin those ceilings
    # to the safe defaults now so untrusted/native layers can only strictly narrow them.
    # When caching remains disabled, leave retention unset so untrusted layers cannot set non-zero caps.
    defaults_map = {
        "allow_network": False,
        "budget_units": 0,
        "privacy": "standard",
        "read_roots": (),
        "allowed_routes": ("offline",),
        "cache_enabled": False,
    }
    for key, fallback in defaults_map.items():
        if limit_state[key] is None:
            limit_state[key] = fallback
            if not sources[key]:
                sources[key].append("default")
    if limit_state["cache_enabled"] is True:
        for key, fallback in (
            ("max_cache_bytes", DEFAULT_MAX_CACHE_BYTES),
            ("max_cache_age_seconds", DEFAULT_MAX_CACHE_AGE_SECONDS),
        ):
            if limit_state[key] is None:
                limit_state[key] = fallback
                if not sources[key]:
                    sources[key].append("default")

    # 3. Untrusted project restrictions (can only narrow; never widen rights, mode, or supply routes)
    if request.project_restrictions is not None:
        proj = request.project_restrictions
        if not isinstance(proj, dict):
            raise ActivationError("invalid_profile", field="project_restrictions")
        _scan_forbidden_keys(proj)
        if proj.keys() - _PROJECT_KEYS:
            raise ActivationError("project_authority", field="project_restrictions")
        if "mode" in proj:
            proj_mode = _validate_mode(proj["mode"])
            if _MODE_RANK[proj_mode] > _MODE_RANK[effective_mode]:
                raise ActivationError("project_authority", field="mode")
            if proj_mode != effective_mode:
                if "mode" not in overridable:
                    raise ActivationError("non_overridable_choice", field="mode")
                effective_mode = proj_mode
                sources["mode"].append("project")
        if "limits" in proj:
            _apply_limits(
                limit_state,
                sources,
                _validate_limits(proj["limits"], base_dir),
                "project",
                is_untrusted_or_native=True,
            )
        if "required_protections" in proj:
            proj_prots = _validate_string_list(
                proj["required_protections"],
                pattern=_PROTECTION_RE,
                max_items=_MAX_PROTECTIONS,
                reason="invalid_profile",
                field="required_protections",
            )
            protections.update(proj_prots)
            sources["required_protections"].append("project")

    # 4. Native product ceilings (accumulate restrictions only)
    if request.native_limits is not None:
        native = request.native_limits
        if not isinstance(native, dict):
            raise ActivationError("invalid_profile", field="native_limits")
        _scan_forbidden_keys(native)
        if native.keys() - _NATIVE_KEYS:
            raise ActivationError("unknown_field", field="native_limits")
        if "limits" in native:
            _apply_limits(
                limit_state,
                sources,
                _validate_limits(native["limits"], base_dir),
                "native",
                is_untrusted_or_native=True,
            )
        if "required_protections" in native:
            native_prots = _validate_string_list(
                native["required_protections"],
                pattern=_PROTECTION_RE,
                max_items=_MAX_PROTECTIONS,
                reason="invalid_profile",
                field="required_protections",
            )
            protections.update(native_prots)
            sources["required_protections"].append("native")

    for key, fallback in (
        ("max_cache_bytes", DEFAULT_MAX_CACHE_BYTES),
        ("max_cache_age_seconds", DEFAULT_MAX_CACHE_AGE_SECONDS),
    ):
        if limit_state[key] is None:
            limit_state[key] = fallback
            if not sources[key]:
                sources[key].append("default")

    resolved_limits = ResolvedLimits(
        allow_network=limit_state["allow_network"],
        budget_units=limit_state["budget_units"],
        privacy=limit_state["privacy"],
        read_roots=limit_state["read_roots"],
        allowed_routes=limit_state["allowed_routes"],
        cache_enabled=limit_state["cache_enabled"],
        max_cache_bytes=limit_state["max_cache_bytes"],
        max_cache_age_seconds=limit_state["max_cache_age_seconds"],
        required_protections=tuple(sorted(protections)),
    )

    requested_mode_effective = request.requested_mode or trusted_mode

    # 5. Forbid downgrading an already-admitted protected job via trusted OR untrusted project layers.
    if request.admitted_mode is not None and (
        _MODE_RANK[trusted_mode] < _MODE_RANK[request.admitted_mode]
        or _MODE_RANK[effective_mode] < _MODE_RANK[request.admitted_mode]
    ):
        compat = CompatibilityResult(
            status="not_required" if effective_mode == "standalone" else "compatible",
            reason_code="ok",
            adapter_kind="absent" if effective_mode == "standalone" else "in_process",
            hooks_verified=False,
            core_version=None,
            capability_digest=None,
        )
        return _finalize_resolution(
            request,
            requested_mode=requested_mode_effective,
            effective_mode=effective_mode,
            status="refused",
            reason_code="admitted_downgrade_forbidden",
            limits=resolved_limits,
            origins=sources,
            compatibility=compat,
            capability_states={},
            fingerprints=fingerprints,
            profile_digest=profile_digest,
            resolved_references=resolved_refs,
        )

    # 6. Standalone mode: never requires importing Core
    if effective_mode == "standalone":
        compat = CompatibilityResult(
            status="not_required",
            reason_code="ok",
            adapter_kind=request.build.adapter_kind if request.build is not None else "absent",
            hooks_verified=request.build.hooks_verified if request.build is not None else False,
            core_version=request.build.version if request.build is not None else None,
            capability_digest=request.build.capability_digest if request.build is not None else None,
        )
        cap_states = {cap: "unverified" for cap in (*request.required_capabilities, *request.optional_capabilities)}
        return _finalize_resolution(
            request,
            requested_mode=requested_mode_effective,
            effective_mode="standalone",
            status="ready",
            reason_code="standalone_default",
            limits=resolved_limits,
            origins=sources,
            compatibility=compat,
            capability_states=cap_states,
            fingerprints=fingerprints,
            profile_digest=profile_digest,
            resolved_references=resolved_refs,
        )

    # 7. Preview & Enabled modes: verify build compatibility & required capabilities
    all_required = tuple(sorted({"activation.v1", *profile_caps, *request.required_capabilities}))
    build = request.build if request.build is not None else describe_core_build()
    compat = check_compatibility(
        all_required,
        build=build,
        expected_capability_digest=request.expected_capability_digest,
        require_in_process=request.require_in_process,
    )
    cap_states: dict[str, str] = {}
    available = set(build.capabilities) if build and build.adapter_kind != "absent" else set()
    for cap in sorted({*all_required, *request.optional_capabilities}):
        if compat.status in ("absent", "incompatible") and cap in all_required:
            if cap not in available or compat.reason_code in ("core_absent", "adapter_missing", "incompatible_build"):
                cap_states[cap] = "refused"
            else:
                cap_states[cap] = "configured"
        elif cap in available:
            cap_states[cap] = "locally_verified" if build.hooks_verified else "supported"
        elif cap in request.optional_capabilities:
            cap_states[cap] = "unverified"
        else:
            cap_states[cap] = "refused"

    if compat.status != "compatible":
        return _finalize_resolution(
            request,
            requested_mode=requested_mode_effective,
            effective_mode=effective_mode,
            status="hold",
            reason_code=compat.reason_code,
            limits=resolved_limits,
            origins=sources,
            compatibility=compat,
            capability_states=cap_states,
            fingerprints=fingerprints,
            profile_digest=profile_digest,
            resolved_references=resolved_refs,
        )

    # 8. Route, destination, grant, source, coverage, and budget readiness checks
    hold_reason: str | None = None
    if request.route_class not in resolved_limits.allowed_routes:
        hold_reason = "unsupported_route"
    elif request.route_class == "api" and not resolved_limits.allow_network and effective_mode == "enabled":
        hold_reason = "unsupported_route"
    elif request.destination_state == "unsupported":
        hold_reason = "unsupported_route"
    elif request.destination_state == "unverified":
        hold_reason = "unverified_destination"
    elif request.grant_state == "revoked":
        hold_reason = "revoked_grant"
    elif request.grant_state == "stale":
        hold_reason = "stale_grant"
    elif request.grant_state == "narrowed":
        hold_reason = "narrowed_grant"
    elif request.source_state == "stale":
        hold_reason = "stale_source"
    elif request.source_state == "incomplete" or request.coverage == "incomplete":
        hold_reason = "incomplete_coverage"
    elif request.budget_state == "insufficient" or (
        effective_mode == "enabled"
        and request.route_class == "api"
        and resolved_limits.budget_units == 0
    ):
        hold_reason = "insufficient_budget"

    if hold_reason is not None:
        return _finalize_resolution(
            request,
            requested_mode=requested_mode_effective,
            effective_mode=effective_mode,
            status="hold",
            reason_code=hold_reason,
            limits=resolved_limits,
            origins=sources,
            compatibility=compat,
            capability_states=cap_states,
            fingerprints=fingerprints,
            profile_digest=profile_digest,
            resolved_references=resolved_refs,
        )

    ready_reason = "preview_ready" if effective_mode == "preview" else "enabled_ready"
    return _finalize_resolution(
        request,
        requested_mode=requested_mode_effective,
        effective_mode=effective_mode,
        status="ready",
        reason_code=ready_reason,
        limits=resolved_limits,
        origins=sources,
        compatibility=compat,
        capability_states=cap_states,
        fingerprints=fingerprints,
        profile_digest=profile_digest,
        resolved_references=resolved_refs,
    )
