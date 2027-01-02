"""Packaged four-product conformance vectors and deliberately incompatible fixtures (EN-01)."""

from __future__ import annotations

import json
from importlib.resources import files
from typing import Any

from .contract import (
    CORE_CAPABILITIES,
    PRODUCTS,
    ActivationRequest,
    BuildDescriptor,
    canonical_digest,
    compute_capability_digest,
    describe_core_build,
)
from .profile import ActivationError, resolve_activation

VECTOR_FILES = (*PRODUCTS, "incompatible")


def _build_from_spec(spec: dict[str, Any] | None) -> BuildDescriptor | None:
    if spec is None:
        return None
    kind = spec.get("kind")
    if kind == "absent":
        return BuildDescriptor(
            distribution="sensei-core",
            version="",
            capabilities=(),
            capability_digest="",
            adapter_kind="absent",
            hooks_verified=False,
        )
    if kind == "compatible":
        return describe_core_build()
    if kind == "artifact_reader_only":
        return BuildDescriptor(
            distribution="sensei-core",
            version=spec.get("version", "0.1.0"),
            capabilities=("envelope.v1", "knowledge.v1"),
            capability_digest=compute_capability_digest(
                version=spec.get("version", "0.1.0"),
                capabilities=("envelope.v1", "knowledge.v1"),
            ),
            adapter_kind="artifact_reader",
            hooks_verified=True,
        )
    if kind == "same_version_wrong_build":
        live = describe_core_build()
        return BuildDescriptor(
            distribution="sensei-core",
            version=live.version,
            capabilities=live.capabilities,
            capability_digest="0" * 64,
            adapter_kind="in_process",
            hooks_verified=False,
        )
    if kind == "custom":
        caps = tuple(spec.get("capabilities", CORE_CAPABILITIES))
        version = spec.get("version", "0.1.0")
        return BuildDescriptor(
            distribution="sensei-core",
            version=version,
            capabilities=caps,
            capability_digest=spec.get(
                "capability_digest",
                compute_capability_digest(version=version, capabilities=caps),
            ),
            adapter_kind=spec.get("adapter_kind", "in_process"),
            hooks_verified=spec.get("hooks_verified", True),
        )
    raise ValueError(f"unknown_build_spec:{kind}")


def load_conformance_vectors() -> dict[str, dict[str, Any]]:
    """Load all packaged four-product conformance vectors and the incompatible fixture."""
    root = files(__package__).joinpath("vectors")
    loaded: dict[str, dict[str, Any]] = {}
    for name in VECTOR_FILES:
        raw = root.joinpath(f"{name}.json").read_bytes()
        loaded[name] = json.loads(raw.decode("utf-8"))
    return loaded


def conformance_fixture_digests() -> dict[str, str]:
    """Return deterministic SHA-256 digests of every packaged vector file plus aggregate digest."""
    root = files(__package__).joinpath("vectors")
    per_file: dict[str, str] = {}
    for name in VECTOR_FILES:
        doc = json.loads(root.joinpath(f"{name}.json").read_bytes().decode("utf-8"))
        per_file[name] = canonical_digest(doc)
    per_file["bundle"] = canonical_digest(per_file)
    return per_file


def evaluate_vector_case(case: dict[str, Any]) -> dict[str, Any]:
    """Execute one conformance vector case against the reference resolver."""
    inp = case["input"]
    live = describe_core_build()
    expected_digest = (
        live.capability_digest
        if inp.get("pin_live_capability_digest")
        else inp.get("expected_capability_digest")
    )
    req = ActivationRequest(
        product=inp["product"],
        workflow=inp["workflow"],
        route_class=inp.get("route_class", "offline"),
        requested_mode=inp.get("requested_mode"),
        profile_document=inp.get("profile"),
        project_restrictions=inp.get("project_restrictions"),
        native_limits=inp.get("native_limits"),
        invocation_limits=inp.get("invocation_limits"),
        required_capabilities=tuple(inp.get("required_capabilities", ())),
        optional_capabilities=tuple(inp.get("optional_capabilities", ())),
        admitted_mode=inp.get("admitted_mode"),
        grant_state=inp.get("grant_state", "unspecified"),
        source_state=inp.get("source_state", "unspecified"),
        destination_state=inp.get("destination_state", "unspecified"),
        budget_state=inp.get("budget_state", "unspecified"),
        cache_decision=inp.get("cache_decision", "none"),
        coverage=inp.get("coverage", "unknown"),
        build=_build_from_spec(inp.get("build")),
        expected_capability_digest=expected_digest,
        require_in_process=inp.get("require_in_process", True),
    )
    try:
        res = resolve_activation(req)
        observed = {
            "requested_mode": res.requested_mode,
            "effective_mode": res.effective_mode,
            "status": res.status,
            "reason_code": res.reason_code,
            "exit_code": res.exit_code,
            "allowed_effects": res.allowed_effects.to_dict(),
            "effects_occurred": res.effects_occurred,
        }
    except ActivationError as exc:
        observed = {
            "requested_mode": inp.get("requested_mode") or "standalone",
            "effective_mode": "standalone",
            "status": exc.status,
            "reason_code": exc.reason_code,
            "exit_code": exc.exit_code,
            "allowed_effects": {
                "import_core": False,
                "network": False,
                "model_dispatch": False,
                "tool_execution": False,
                "workspace_write": False,
                "journal_mutation": False,
                "cache_publication": False,
                "budget_reservation": False,
                "approval_or_publish": False,
            },
            "effects_occurred": False,
        }
    expected = case["expected"]
    mismatches = {
        key: {"expected": expected[key], "observed": observed.get(key)}
        for key in expected
        if observed.get(key) != expected[key]
    }
    return {
        "id": case["id"],
        "passed": not mismatches,
        "expected": expected,
        "observed": observed,
        "mismatches": mismatches,
    }


def verify_conformance_vectors() -> dict[str, Any]:
    """Verify all packaged four-product vectors and incompatible fixtures."""
    vectors = load_conformance_vectors()
    results: dict[str, list[dict[str, Any]]] = {}
    total = passed = 0
    for name, doc in vectors.items():
        suite_results = []
        for case in doc["cases"]:
            row = evaluate_vector_case(case)
            suite_results.append(row)
            total += 1
            if row["passed"]:
                passed += 1
        results[name] = suite_results
    return {
        "schema": "sensei.activation-vectors-report/1",
        "passed": total == passed and total > 0,
        "total_cases": total,
        "passed_cases": passed,
        "failed_cases": total - passed,
        "digests": conformance_fixture_digests(),
        "suites": results,
    }
