"""Self-contained synthetic campaign fixture and strict negative-control harness."""

from __future__ import annotations

import copy
from typing import Any

from .contract import (
    ATTEMPT_CLASSES,
    BOUNDARY_MUTATIONS,
    CASE_MODES,
    CASES,
    DISTRIBUTIONS,
    EFFECT_COUNTERS,
    INPUT_SCHEMA,
    INSTALL_CHECK_NAMES,
    ISOLATION_CHECK_KEYS,
    PRODUCTS,
    REQUIRED_VARIANTS,
    ROLLBACK_CHECK_KEYS,
    canonical_digest,
)
from .evaluate import evaluate_campaign

_SYNTH_CAP_DIGEST = "8d783c90149708d53d0361c928f722eed2485f7d68db1752426f2ef3bd4a09d3"

_PRODUCT_WORKFLOWS = {
    "code-sensei": ["staged", "context", "architecture-repair"],
    "manager-sensei": ["initiative", "impact"],
    "review-sensei": ["architecture-audit", "review", "decision"],
    "qa-sensei": ["retry-impact", "plan-workflow"],
}

_PRODUCT_VERSIONS = {
    "sensei-core": "0.1.0",
    "code-sensei": "0.1.0a1",
    "manager-sensei": "0.1.0a1",
    "review-sensei": "0.9.12",
    "qa-sensei": "0.1.0a2",
}


def build_synthetic_campaign(*, include_code_linux: bool = True, merged: bool = True) -> dict[str, Any]:
    """Build a 100% self-contained synthetic EN-05..EN-08 campaign for offline CI tests."""
    builds: dict[str, Any] = {}
    for dist in DISTRIBUTIONS:
        wheel_sha = canonical_digest({"fixture_wheel": dist, "version": _PRODUCT_VERSIONS[dist]})
        sdist_sha = canonical_digest({"fixture_sdist": dist, "version": _PRODUCT_VERSIONS[dist]})
        rev = canonical_digest({"fixture_rev": dist})[:40]
        platforms = ["macos", "linux"] if (dist == "code-sensei" and include_code_linux) else ["macos"]
        builds[dist] = {
            "revision": rev,
            "version": _PRODUCT_VERSIONS[dist],
            "wheel_sha256": wheel_sha,
            "sdist_sha256": sdist_sha,
            "candidate_status": "merged_release_candidate" if merged else "pre_merge_enablement_candidate",
            "capability_digest": _SYNTH_CAP_DIGEST if dist == "sensei-core" else None,
            "module_origin_redacted": f"<venv>/site-packages/{dist.replace('-', '_')}",
            "executable_version": f"{dist} {_PRODUCT_VERSIONS[dist]}",
            "platforms_tested": platforms,
        }

    cases: list[dict[str, Any]] = []
    for product in PRODUCTS:
        for case in CASES:
            mode = CASE_MODES[case]
            reason = {
                "S0": "standalone_default",
                "S1": "standalone_default",
                "P0": "preview_ready",
                "P1": "stale_source",
                "E0": "enabled_ready",
                "E1": "incompatible_build",
                "E2": "enabled_ready",
                "R0": "standalone_default",
            }[case]
            exit_code = 1 if case in ("P1", "E1") else 0
            core_imported = case not in ("S0", "S1", "R0")
            effects_occurred = case in ("E0",)
            counters = {c: 0 for c in EFFECT_COUNTERS}
            if case == "E0":
                counters["writes"] = 1
                if product == "qa-sensei":
                    counters["tests"] = 1
            if product == "code-sensei" and not include_code_linux:
                obs_p, held_p = ["macos"], ["linux"]
            elif product == "code-sensei":
                obs_p, held_p = ["macos", "linux"], []
            else:
                obs_p, held_p = ["macos"], []

            cases.append(
                {
                    "id": f"{product}-{case}",
                    "product": product,
                    "case": case,
                    "mode": mode,
                    "status": "verified",
                    "workflows": _PRODUCT_WORKFLOWS[product],
                    "platforms_observed": obs_p,
                    "platforms_held": held_p,
                    "cli_evidence": {
                        "verified": True,
                        "command_redacted": f"{product} --core-mode {mode} --core-explain --json",
                        "exit_code": exit_code,
                        "reason_code": reason,
                        "effective_mode": mode,
                        "core_imported": core_imported,
                        "human_json_parity": True,
                        "executable_origin_outside_checkout": True,
                    },
                    "host_evidence": {
                        "verified": True,
                        "api_entry": f"{product.replace('-', '_')}.core_activation",
                        "exit_code": exit_code,
                        "reason_code": reason,
                        "effective_mode": mode,
                        "core_imported": core_imported,
                        "package_origin_outside_checkout": True,
                    },
                    "business_effect_observation": {
                        "observer_active": True,
                        "independent_check": f"synthetic native observer for {product} {case}",
                        "verified": True,
                        "effects_occurred": effects_occurred,
                        "counters": counters,
                    },
                    "variants_verified": list(REQUIRED_VARIANTS[case]),
                    "build_ref": {
                        "product_wheel_sha256": builds[product]["wheel_sha256"],
                        "core_wheel_sha256": None if case == "S0" else builds["sensei-core"]["wheel_sha256"],
                    },
                    "hold_reason": None,
                    "hold_owner": None,
                    "next_action": None,
                }
            )

    routes = [
        {
            "product": "code-sensei",
            "workflow": "staged",
            "transport": "loopback_http_127_0_0_1",
            "tool_visibility": "explicit_allowlist",
            "output_sink": "local_stage_receipt_and_patch",
            "support_state": "verified_loopback",
            "session_bound": True,
            "final_verifier_bound": True,
            "screened_digest_matches_transmitted": True,
            "request_refusal_sends": 0,
            "response_refusal_unsafe_writes": 0,
            "fallback_or_unprotected_retry": False,
            "positive_control_verified": True,
            "standalone_privacy_preserved": True,
            "note": "Four-receipt local report and provider packets verified under PrivacySession.",
        },
        {
            "product": "manager-sensei",
            "workflow": "initiative-plan",
            "transport": "loopback_http_127_0_0_1",
            "tool_visibility": "blocked_tools_and_attachments",
            "output_sink": "local_planner_draft_journal",
            "support_state": "verified_loopback",
            "session_bound": True,
            "final_verifier_bound": True,
            "screened_digest_matches_transmitted": True,
            "request_refusal_sends": 0,
            "response_refusal_unsafe_writes": 0,
            "fallback_or_unprotected_retry": False,
            "positive_control_verified": True,
            "standalone_privacy_preserved": True,
            "note": "Bound outbound_privacy and provider_integration with unpatched loopback TCP verification.",
        },
        {
            "product": "review-sensei",
            "workflow": "review-http",
            "transport": "loopback_http_127_0_0_1",
            "tool_visibility": "no_unverified_tools",
            "output_sink": "local_review_journal",
            "support_state": "verified_loopback",
            "session_bound": True,
            "final_verifier_bound": True,
            "screened_digest_matches_transmitted": True,
            "request_refusal_sends": 0,
            "response_refusal_unsafe_writes": 0,
            "fallback_or_unprotected_retry": False,
            "positive_control_verified": True,
            "standalone_privacy_preserved": True,
            "note": "HTTP review route verified with outbound_privacy_scope, AdaptedDispatch, and grant fence.",
        },
        {
            "product": "review-sensei",
            "workflow": "decision-http",
            "transport": "loopback_http_127_0_0_1",
            "tool_visibility": "no_unverified_tools",
            "output_sink": "local_decision_journal",
            "support_state": "verified_loopback",
            "session_bound": True,
            "final_verifier_bound": True,
            "screened_digest_matches_transmitted": True,
            "request_refusal_sends": 0,
            "response_refusal_unsafe_writes": 0,
            "fallback_or_unprotected_retry": False,
            "positive_control_verified": True,
            "standalone_privacy_preserved": True,
            "note": "All 5 concrete HTTP Decision adapters bound with distinct decision-v1 intent digest.",
        },
        {
            "product": "review-sensei",
            "workflow": "hosted-publication",
            "transport": "hosted_github_api",
            "tool_visibility": "unverified",
            "output_sink": "github_publish",
            "support_state": "held",
            "session_bound": False,
            "final_verifier_bound": False,
            "screened_digest_matches_transmitted": False,
            "request_refusal_sends": 0,
            "response_refusal_unsafe_writes": 0,
            "fallback_or_unprotected_retry": False,
            "positive_control_verified": True,
            "standalone_privacy_preserved": True,
            "note": "Hosted V6 runner and autofix publisher explicitly held with zero sends.",
        },
        {
            "product": "qa-sensei",
            "workflow": "retry-impact",
            "transport": "offline_local_probe",
            "tool_visibility": "offline_frozen_oracle",
            "output_sink": "local_checkpoint_bundle",
            "support_state": "verified_offline",
            "session_bound": True,
            "final_verifier_bound": True,
            "screened_digest_matches_transmitted": True,
            "request_refusal_sends": 0,
            "response_refusal_unsafe_writes": 0,
            "fallback_or_unprotected_retry": False,
            "positive_control_verified": True,
            "standalone_privacy_preserved": True,
            "note": "QA retry proof stays strictly offline; R6 probe approval held separately.",
        },
        {
            "product": "qa-sensei",
            "workflow": "plan-workflow",
            "transport": "loopback_http_127_0_0_1",
            "tool_visibility": "explicit_allowlist",
            "output_sink": "local_planner_out_dir",
            "support_state": "verified_loopback",
            "session_bound": True,
            "final_verifier_bound": True,
            "screened_digest_matches_transmitted": True,
            "request_refusal_sends": 0,
            "response_refusal_unsafe_writes": 0,
            "fallback_or_unprotected_retry": False,
            "positive_control_verified": True,
            "standalone_privacy_preserved": True,
            "note": "QA protected planning binds outbound_privacy and route_boundary across 5 screened surfaces.",
        },
        {
            "product": "qa-sensei",
            "workflow": "native-cli-opaque",
            "transport": "native_cli",
            "tool_visibility": "opaque_unverifiable",
            "output_sink": "subprocess_cli",
            "support_state": "unsupported",
            "session_bound": False,
            "final_verifier_bound": False,
            "screened_digest_matches_transmitted": False,
            "request_refusal_sends": 0,
            "response_refusal_unsafe_writes": 0,
            "fallback_or_unprotected_retry": False,
            "positive_control_verified": True,
            "standalone_privacy_preserved": True,
            "note": "Unverified protected native CLIs remain disabled and refused before spawn.",
        },
    ]

    mutation_controls = {
        product: {
            name: {
                "refused_before_effect": True,
                "prohibited_effects": 0,
                "reason_code": f"refused_{name}",
            }
            for name in BOUNDARY_MUTATIONS
        }
        for product in PRODUCTS
    }

    accounting = {}
    for product in PRODUCTS:
        accounting[product] = {
            "original_task_id": f"task-{product}-001",
            "operation_id": f"op-{product}-001",
            "reservation_preceded_send": True,
            "denied_or_offline_charge_count": 0,
            "attempts": {
                cls_name: {
                    "observed": True,
                    "settled_once": cls_name in ("succeeded", "failed_billable"),
                    "preserved_unresolved": cls_name == "unknown_delivery",
                }
                for cls_name in ATTEMPT_CLASSES
            },
            "spend": {
                "known_measured_units": 120,
                "estimated_units": 150,
                "unknown_spend_count": 1,
                "unknown_price_preserved": True,
                "unknown_spend_zero_filled": False,
                "review_decision_separated": True,
            },
            "before_after_counters": {
                "observer_active": True,
                "before": {c: 0 for c in EFFECT_COUNTERS},
                "after_first_attempt": {
                    "dispatches": 0 if product == "qa-sensei" else 1,
                    "charges": 0 if product == "qa-sensei" else 1,
                    "tests": 1 if product == "qa-sensei" else 0,
                    "approvals": 0,
                    "writes": 1,
                },
                "after_terminal_replay": {
                    "dispatches": 0 if product == "qa-sensei" else 1,
                    "charges": 0 if product == "qa-sensei" else 1,
                    "tests": 1 if product == "qa-sensei" else 0,
                    "approvals": 0,
                    "writes": 1,
                },
                "after_fresh_restart": {
                    "dispatches": 0 if product == "qa-sensei" else 1,
                    "charges": 0 if product == "qa-sensei" else 1,
                    "tests": 1 if product == "qa-sensei" else 0,
                    "approvals": 0,
                    "writes": 1,
                },
                "positive_control_per_counter": {c: True for c in EFFECT_COUNTERS},
            },
            "isolation_checks": {k: True for k in ISOLATION_CHECK_KEYS},
            "rollback": {k: True for k in ROLLBACK_CHECK_KEYS},
            "unresolved_reconciliation_steps": [
                {
                    "state": "unknown_delivery",
                    "required_action": "Inspect native attempt journal and reconcile with operator before releasing reservation.",
                },
                {
                    "state": "damaged_or_missing_receipt",
                    "required_action": "Hold resume, verify immutable native evidence, and start a fresh task only if explicitly approved.",
                },
            ],
        }

    distribution = {
        "artifacts": {
            dist: {
                "wheel_sha256": builds[dist]["wheel_sha256"],
                "sdist_sha256": builds[dist]["sdist_sha256"],
                "version": builds[dist]["version"],
                "revision": builds[dist]["revision"],
                "same_version_collision_risk": dist in ("sensei-core", "review-sensei"),
                "release_pin_guidance": (
                    f"Pin {dist} by exact release version + wheel SHA-256; reject same-version builds missing required hooks."
                ),
                "en05_06_07_digest_reconciled": True,
            }
            for dist in DISTRIBUTIONS
        },
        "install_matrix": {
            product: {name: True for name in INSTALL_CHECK_NAMES} for product in PRODUCTS
        },
        "hosted_and_ci_wiring": {
            product: {
                "trusted_config_only": True,
                "pr_self_enable_refused": True,
                "credential_disclosure_blocked": True,
                "publisher_activation_blocked": True,
                "status": "typed_refusal_held" if product == "review-sensei" else "supported_offline_ci",
            }
            for product in PRODUCTS
        },
        "independent_gates": {
            "w3_paired_qualification": {
                "status": "separate" if merged else "held",
                "owner": "CORE-W3 / Core #30",
                "next_action": "Track separately under Core #30 paired W3 qualification.",
            },
            "qa_r6_probe_approval": {
                "status": "separate" if merged else "held",
                "owner": "Independent Reviewer / QA #130",
                "next_action": "Obtain independent approval of rebuilt R6 probe bytes before updating mapping.json and approval.json.",
            },
            "code_linux_host_leg": {
                "status": "verified" if include_code_linux else "held",
                "owner": "CODE-HOST / Linux CI runner",
                "next_action": "Run installed Code activation matrix on Linux runner." if not include_code_linux else "Verified on Linux and macOS.",
            },
            "live_provider_inference": {
                "status": "held",
                "owner": "Operator / Security owner",
                "next_action": "Requires separate live-provider authorization, account binding, and per-route qualification.",
            },
            "hosted_publication": {
                "status": "held",
                "owner": "Release / Platform owner",
                "next_action": "Requires separate trusted-deployment qualification and explicit publication authority.",
            },
        },
        "rollout_plan": {
            "offline_pilot_steps": [
                "Verify all 5 wheel SHA-256 digests against the frozen build inventory.",
                "Install into isolated venvs outside checkouts and run --core-explain --json for each product.",
                "Run --core-mode preview before enabling any workflow on pinned offline inputs.",
                "Keep live providers, native CLIs, and hosted publishers disabled until separately qualified.",
            ],
            "per_workflow_rollback": {
                "code-sensei": "Omit --core-profile/--core-mode (or pass --core-mode standalone) for new tasks; retain admitted enabled checkpoints.",
                "manager-sensei": "Pass --core-mode standalone for new initiatives; keep admitted enabled planner journals intact.",
                "review-sensei": "Run review-sensei architecture-audit without --core-mode enabled for new reviews; preserve admitted journals.",
                "qa-sensei": "Run qa-sensei architecture retry-impact without --core-mode enabled for new subjects; preserve admitted checkpoints.",
            },
        },
    }

    return {
        "schema": INPUT_SCHEMA,
        "campaign_id": "synthetic-ci-fixture",
        "python_version": "3.14.6",
        "host_platform": "macos",
        "candidate_notice": (
            "Synthetic self-contained CI conformance fixture."
            if merged
            else "Pre-merge enablement candidate; Code Linux leg and QA R6 remain held."
        ),
        "builds": builds,
        "activation_cases": cases,
        "boundaries": {
            "routes": routes,
            "mutation_controls": mutation_controls,
        },
        "accounting": accounting,
        "distribution": distribution,
    }


def _control_mutations() -> list[tuple[str, str, Any]]:
    def drop_case(doc: dict[str, Any]) -> None:
        doc["activation_cases"] = [r for r in doc["activation_cases"] if r["id"] != "code-sensei-E1"]

    def duplicate_case(doc: dict[str, Any]) -> None:
        target = next(r for r in doc["activation_cases"] if r["id"] == "manager-sensei-P0")
        doc["activation_cases"].append(copy.deepcopy(target))

    def break_cli_host_parity(doc: dict[str, Any]) -> None:
        target = next(r for r in doc["activation_cases"] if r["id"] == "review-sensei-E0")
        target["host_evidence"]["verified"] = False

    def import_core_in_standalone(doc: dict[str, Any]) -> None:
        target = next(r for r in doc["activation_cases"] if r["id"] == "qa-sensei-S1")
        target["cli_evidence"]["core_imported"] = True

    def preview_side_effect(doc: dict[str, Any]) -> None:
        target = next(r for r in doc["activation_cases"] if r["id"] == "code-sensei-P0")
        target["business_effect_observation"]["counters"]["writes"] = 1

    def substitute_build_digest(doc: dict[str, Any]) -> None:
        target = next(r for r in doc["activation_cases"] if r["id"] == "review-sensei-E1")
        target["build_ref"]["product_wheel_sha256"] = "0" * 64

    def disable_observer(doc: dict[str, Any]) -> None:
        target = next(r for r in doc["activation_cases"] if r["id"] == "manager-sensei-E2")
        target["business_effect_observation"]["observer_active"] = False

    def leak_boundary_canary(doc: dict[str, Any]) -> None:
        doc["boundaries"]["mutation_controls"]["code-sensei"]["privacy_canary"]["prohibited_effects"] = 1

    def claim_live_provider_approved(doc: dict[str, Any]) -> None:
        doc["distribution"]["independent_gates"]["live_provider_inference"]["status"] = "approved"

    def zero_fill_unknown_spend(doc: dict[str, Any]) -> None:
        doc["accounting"]["manager-sensei"]["spend"]["unknown_spend_zero_filled"] = True

    def nonzero_replay_dispatch(doc: dict[str, Any]) -> None:
        doc["accounting"]["review-sensei"]["before_after_counters"]["after_terminal_replay"]["dispatches"] += 1

    def break_rollback_preservation(doc: dict[str, Any]) -> None:
        doc["accounting"]["qa-sensei"]["rollback"]["admitted_downgrade_refused"] = False

    def allow_same_version_incompatible(doc: dict[str, Any]) -> None:
        doc["distribution"]["install_matrix"]["review-sensei"]["same_version_incompatible_rejected"] = False

    def mark_all_boundary_routes_held(doc: dict[str, Any]) -> None:
        for row in doc["boundaries"]["routes"]:
            row["support_state"] = "held"

    return [
        ("missing_case_row", "missing_activation_cases", drop_case),
        ("duplicate_case_row", "duplicate_case_row", duplicate_case),
        ("unverified_cli_host_parity", "unverified_cli_host_parity", break_cli_host_parity),
        ("standalone_imports_core", "standalone_imported_core", import_core_in_standalone),
        ("preview_has_side_effect", "prohibited_effect_on_zero_effect_case", preview_side_effect),
        ("substituted_build_digest", "substituted_product_build", substitute_build_digest),
        ("disabled_observer", "disabled_or_unverified_observer", disable_observer),
        ("boundary_mutation_unblocked", "boundary_mutation_not_blocked", leak_boundary_canary),
        ("all_boundary_routes_held", "product_missing_verified_boundary_route", mark_all_boundary_routes_held),
        ("live_provider_claimed_approved", "prohibited_gate_not_held", claim_live_provider_approved),
        ("silent_zero_filled_spend", "silent_zero_filled_unknown_spend", zero_fill_unknown_spend),
        ("nonzero_replay_effect", "nonzero_terminal_replay_delta", nonzero_replay_dispatch),
        ("missing_rollback", "rollback_preservation_failed", break_rollback_preservation),
        (
            "same_version_incompatible_unrejected",
            "install_check_failed:same_version_incompatible_rejected",
            allow_same_version_incompatible,
        ),
    ]


def run_negative_controls(base_campaign: dict[str, Any]) -> dict[str, Any]:
    """Run all 14 isolated negative controls and confirm each prevents a clean aggregate."""
    results: list[dict[str, Any]] = []
    passed = 0
    for name, expected_code, mutator in _control_mutations():
        mutated = copy.deepcopy(base_campaign)
        mutator(mutated)
        manifest = evaluate_campaign(mutated)
        codes = [v["code"] for v in manifest["violations"]]
        ok = manifest["decision"] == "invalid" and manifest["exit_code"] == 2 and expected_code in codes
        if ok:
            passed += 1
        results.append(
            {
                "name": name,
                "expected_code": expected_code,
                "observed_decision": manifest["decision"],
                "observed_exit_code": manifest["exit_code"],
                "observed_codes": codes,
                "passed": ok,
            }
        )
    return {
        "total": len(results),
        "passed": passed,
        "all_passed": passed == len(results),
        "results": results,
    }
