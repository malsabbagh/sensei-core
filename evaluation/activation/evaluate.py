"""Black-box evaluator for EN-05, EN-06, EN-07, and EN-08 activation conformance."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .contract import (
    ALWAYS_HELD_GATES,
    ATTEMPT_CLASSES,
    BOUNDARY_MUTATIONS,
    CANDIDATE_STATES,
    CASE_MODES,
    CASE_STATUSES,
    CASES,
    DISTRIBUTIONS,
    EFFECT_COUNTERS,
    HOSTED_WIRING_STATES,
    INDEPENDENT_GATE_KEYS,
    INPUT_SCHEMA,
    INSTALL_CHECK_NAMES,
    ISOLATION_CHECK_KEYS,
    MANIFEST_SCHEMA,
    NO_CORE_IMPORT_CASES,
    PLATFORMS,
    PRODUCTS,
    REQUIRED_VARIANTS,
    ROLLBACK_CHECK_KEYS,
    SUPPORT_STATES,
    VERIFIED_LOOPBACK_TRANSPORTS,
    VERIFIED_OFFLINE_TRANSPORTS,
    VERIFIED_SAFE_TRANSPORTS,
    ZERO_EFFECT_CASES,
    ActivationValidationError,
    canonical_digest,
    is_count,
    is_digest,
    is_oid,
    is_version,
    require,
    scan_redaction_hygiene,
    sha256_file,
    validate_closed_keys,
    validate_counter_map,
)


def _check_non_empty_str(value: Any) -> bool:
    return type(value) is str and bool(value.strip())


def _evaluate_builds(
    builds: Any,
    *,
    wheel_paths: dict[str, str | Path] | None,
    violations: list[dict[str, Any]],
    holds: list[dict[str, Any]],
) -> dict[str, Any]:
    require(type(builds) is dict, "invalid_builds_section")
    missing_dists = [d for d in DISTRIBUTIONS if d not in builds]
    extra_dists = [d for d in builds if d not in DISTRIBUTIONS]
    if missing_dists:
        violations.append({"suite": "builds", "code": "missing_distributions", "detail": missing_dists})
    if extra_dists:
        violations.append({"suite": "builds", "code": "unknown_distributions", "detail": extra_dists})

    verified_builds: dict[str, Any] = {}
    for dist in DISTRIBUTIONS:
        entry = builds.get(dist)
        if type(entry) is not dict:
            continue
        expected_fields = (
            "revision",
            "version",
            "wheel_sha256",
            "sdist_sha256",
            "candidate_status",
            "capability_digest",
            "module_origin_redacted",
            "executable_version",
            "platforms_tested",
        )
        if set(entry.keys()) != set(expected_fields):
            violations.append(
                {
                    "suite": "builds",
                    "code": "invalid_build_fields",
                    "distribution": dist,
                    "detail": sorted(set(entry.keys()) ^ set(expected_fields)),
                }
            )
            continue
        if not is_oid(entry["revision"]):
            violations.append({"suite": "builds", "code": "invalid_revision", "distribution": dist})
        if not is_version(entry["version"]):
            violations.append({"suite": "builds", "code": "invalid_version", "distribution": dist})
        if not is_digest(entry["wheel_sha256"]):
            violations.append({"suite": "builds", "code": "invalid_wheel_sha256", "distribution": dist})
        if entry["sdist_sha256"] is not None and not is_digest(entry["sdist_sha256"]):
            violations.append({"suite": "builds", "code": "invalid_sdist_sha256", "distribution": dist})
        if entry["candidate_status"] not in CANDIDATE_STATES:
            violations.append(
                {"suite": "builds", "code": "invalid_candidate_status", "distribution": dist}
            )
        if entry["capability_digest"] is not None and not is_digest(entry["capability_digest"]):
            violations.append(
                {"suite": "builds", "code": "invalid_capability_digest", "distribution": dist}
            )
        if not _check_non_empty_str(entry["module_origin_redacted"]) or not _check_non_empty_str(
            entry["executable_version"]
        ):
            violations.append(
                {"suite": "builds", "code": "missing_origin_or_version", "distribution": dist}
            )
        platforms = entry["platforms_tested"]
        if (
            type(platforms) is not list
            or not platforms
            or any(p not in PLATFORMS for p in platforms)
            or len(set(platforms)) != len(platforms)
        ):
            violations.append(
                {"suite": "builds", "code": "invalid_platforms_tested", "distribution": dist}
            )

        wheel_file_verified = False
        if wheel_paths and dist in wheel_paths:
            actual = sha256_file(wheel_paths[dist])
            if actual != entry["wheel_sha256"]:
                violations.append(
                    {
                        "suite": "builds",
                        "code": "wheel_bytes_mismatch",
                        "distribution": dist,
                        "expected": entry["wheel_sha256"],
                        "observed": actual,
                    }
                )
            else:
                wheel_file_verified = True

        if entry["candidate_status"] == "pre_merge_enablement_candidate":
            holds.append(
                {
                    "suite": "builds",
                    "code": "pre_merge_enablement_candidate",
                    "distribution": dist,
                    "detail": (
                        f"{dist} {entry['version']}@{entry['revision'][:12]} is a pre-merge "
                        "enablement PR candidate; rerun after PR merges."
                    ),
                }
            )

        verified_builds[dist] = {
            **entry,
            "wheel_file_verified": wheel_file_verified,
        }
    return verified_builds


def _evaluate_en05(
    cases: Any,
    builds: dict[str, Any],
    *,
    violations: list[dict[str, Any]],
    holds: list[dict[str, Any]],
) -> dict[str, Any]:
    require(type(cases) is list, "invalid_activation_cases")
    seen_ids: set[str] = set()
    by_id: dict[str, dict[str, Any]] = {}
    per_product_counts: dict[str, dict[str, int]] = {
        p: {"verified": 0, "held": 0, "unverified": 0, "failed": 0, "total": 0}
        for p in PRODUCTS
    }
    platform_holds: list[dict[str, Any]] = []

    expected_case_fields = (
        "id",
        "product",
        "case",
        "mode",
        "status",
        "workflows",
        "platforms_observed",
        "platforms_held",
        "cli_evidence",
        "host_evidence",
        "business_effect_observation",
        "variants_verified",
        "build_ref",
        "hold_reason",
        "hold_owner",
        "next_action",
    )

    for idx, row in enumerate(cases):
        if type(row) is not dict:
            violations.append({"suite": "EN-05", "code": "invalid_case_row", "index": idx})
            continue
        if set(row.keys()) != set(expected_case_fields):
            violations.append(
                {
                    "suite": "EN-05",
                    "code": "invalid_case_fields",
                    "id": row.get("id", f"index:{idx}"),
                    "detail": sorted(set(row.keys()) ^ set(expected_case_fields)),
                }
            )
            continue

        row_id = row["id"]
        product = row["product"]
        case = row["case"]
        mode = row["mode"]
        status = row["status"]

        if product not in PRODUCTS or case not in CASES or row_id != f"{product}-{case}":
            violations.append({"suite": "EN-05", "code": "invalid_case_identity", "id": row_id})
            continue
        if row_id in seen_ids:
            violations.append({"suite": "EN-05", "code": "duplicate_case_row", "id": row_id})
            continue
        seen_ids.add(row_id)
        by_id[row_id] = row

        if mode != CASE_MODES[case]:
            violations.append(
                {
                    "suite": "EN-05",
                    "code": "case_mode_mismatch",
                    "id": row_id,
                    "expected": CASE_MODES[case],
                    "observed": mode,
                }
            )
        if status not in CASE_STATUSES:
            violations.append({"suite": "EN-05", "code": "invalid_case_status", "id": row_id})
            continue
        per_product_counts[product][status] += 1
        per_product_counts[product]["total"] += 1

        if status == "failed":
            violations.append({"suite": "EN-05", "code": "activation_case_failed", "id": row_id})

        if status in ("held", "unverified"):
            if not (
                _check_non_empty_str(row["hold_reason"])
                and _check_non_empty_str(row["hold_owner"])
                and _check_non_empty_str(row["next_action"])
            ):
                violations.append({"suite": "EN-05", "code": "missing_hold_metadata", "id": row_id})
            holds.append(
                {
                    "suite": "EN-05",
                    "code": "activation_case_held",
                    "id": row_id,
                    "owner": row["hold_owner"],
                    "reason": row["hold_reason"],
                    "next_action": row["next_action"],
                }
            )

        # Platform coverage checks (Code requires both linux & macOS; track missing leg explicitly)
        obs_platforms = row["platforms_observed"]
        held_platforms = row["platforms_held"]
        if (
            type(obs_platforms) is not list
            or type(held_platforms) is not list
            or any(p not in PLATFORMS for p in obs_platforms)
            or any(p not in PLATFORMS for p in held_platforms)
            or (set(obs_platforms) & set(held_platforms))
        ):
            violations.append({"suite": "EN-05", "code": "invalid_platform_lists", "id": row_id})
        else:
            if status == "verified" and not obs_platforms:
                violations.append({"suite": "EN-05", "code": "no_platform_observed", "id": row_id})
            if product == "code-sensei":
                if "linux" not in obs_platforms and "linux" not in held_platforms:
                    violations.append(
                        {"suite": "EN-05", "code": "code_linux_platform_unaccounted", "id": row_id}
                    )
                if "linux" in held_platforms:
                    platform_holds.append({"id": row_id, "product": product, "platform": "linux"})
                if "macos" not in obs_platforms and "macos" not in held_platforms:
                    violations.append(
                        {"suite": "EN-05", "code": "code_macos_platform_unaccounted", "id": row_id}
                    )

        # Build reference binding check (rejects substituted build digests)
        build_ref = row["build_ref"]
        if type(build_ref) is not dict or set(build_ref.keys()) != {
            "product_wheel_sha256",
            "core_wheel_sha256",
        }:
            violations.append({"suite": "EN-05", "code": "invalid_build_ref", "id": row_id})
        else:
            prod_build = builds.get(product)
            core_build = builds.get("sensei-core")
            if prod_build and build_ref["product_wheel_sha256"] != prod_build["wheel_sha256"]:
                violations.append(
                    {
                        "suite": "EN-05",
                        "code": "substituted_product_build",
                        "id": row_id,
                    }
                )
            if case == "S0":
                if build_ref["core_wheel_sha256"] is not None:
                    violations.append(
                        {"suite": "EN-05", "code": "s0_must_have_absent_core", "id": row_id}
                    )
            elif core_build and build_ref["core_wheel_sha256"] != core_build["wheel_sha256"]:
                violations.append(
                    {"suite": "EN-05", "code": "substituted_core_build", "id": row_id}
                )

        # CLI + typed host parity checks
        cli_ev = row["cli_evidence"]
        host_ev = row["host_evidence"]
        cli_keys = (
            "verified",
            "command_redacted",
            "exit_code",
            "reason_code",
            "effective_mode",
            "core_imported",
            "human_json_parity",
            "executable_origin_outside_checkout",
        )
        host_keys = (
            "verified",
            "api_entry",
            "exit_code",
            "reason_code",
            "effective_mode",
            "core_imported",
            "package_origin_outside_checkout",
        )
        cli_ok = type(cli_ev) is dict and set(cli_ev.keys()) == set(cli_keys)
        host_ok = type(host_ev) is dict and set(host_ev.keys()) == set(host_keys)
        if not cli_ok or not host_ok:
            violations.append({"suite": "EN-05", "code": "invalid_cli_or_host_evidence", "id": row_id})
            continue

        # Business effect observation
        biz = row["business_effect_observation"]
        biz_keys = ("observer_active", "independent_check", "verified", "effects_occurred", "counters")
        if type(biz) is not dict or set(biz.keys()) != set(biz_keys):
            violations.append({"suite": "EN-05", "code": "invalid_business_observation", "id": row_id})
            continue
        try:
            validate_counter_map(biz["counters"], "invalid_case_effect_counters")
        except ActivationValidationError as exc:
            violations.append({"suite": "EN-05", "code": str(exc), "id": row_id})
            continue

        cli_parity = cli_ev["human_json_parity"]
        if cli_parity is False or (
            (status == "verified" or _check_non_empty_str(cli_ev["command_redacted"]))
            and cli_parity is not True
        ):
            violations.append({"suite": "EN-05", "code": "human_json_parity_failed", "id": row_id})

        if status == "verified":
            if cli_ev["verified"] is not True or host_ev["verified"] is not True:
                violations.append(
                    {"suite": "EN-05", "code": "unverified_cli_host_parity", "id": row_id}
                )
            if (
                cli_ev["executable_origin_outside_checkout"] is not True
                or host_ev["package_origin_outside_checkout"] is not True
            ):
                violations.append(
                    {"suite": "EN-05", "code": "not_outside_checkout", "id": row_id}
                )
            if cli_ev["effective_mode"] != mode or host_ev["effective_mode"] != mode:
                violations.append(
                    {"suite": "EN-05", "code": "effective_mode_parity_mismatch", "id": row_id}
                )
            if biz["observer_active"] is not True or biz["verified"] is not True:
                violations.append(
                    {"suite": "EN-05", "code": "disabled_or_unverified_observer", "id": row_id}
                )
            if not _check_non_empty_str(biz["independent_check"]):
                violations.append(
                    {"suite": "EN-05", "code": "missing_independent_check_desc", "id": row_id}
                )

            if case in NO_CORE_IMPORT_CASES and (
                cli_ev["core_imported"] is not False or host_ev["core_imported"] is not False
            ):
                violations.append(
                    {"suite": "EN-05", "code": "standalone_imported_core", "id": row_id}
                )

            if case in ZERO_EFFECT_CASES:
                nonzero = {k: v for k, v in biz["counters"].items() if v != 0}
                if biz["effects_occurred"] is not False or nonzero:
                    violations.append(
                        {
                            "suite": "EN-05",
                            "code": "prohibited_effect_on_zero_effect_case",
                            "id": row_id,
                            "nonzero": nonzero,
                        }
                    )

            variants = row["variants_verified"]
            if type(variants) is not list:
                violations.append({"suite": "EN-05", "code": "invalid_variants_list", "id": row_id})
            else:
                missing_v = [v for v in REQUIRED_VARIANTS[case] if v not in variants]
                if missing_v:
                    violations.append(
                        {
                            "suite": "EN-05",
                            "code": "missing_required_case_variants",
                            "id": row_id,
                            "missing": missing_v,
                        }
                    )

    expected_ids = [f"{p}-{c}" for p in PRODUCTS for c in CASES]
    missing_ids = [cid for cid in expected_ids if cid not in seen_ids]
    if missing_ids:
        violations.append({"suite": "EN-05", "code": "missing_activation_cases", "missing": missing_ids})

    if platform_holds:
        holds.append(
            {
                "suite": "EN-05",
                "code": "code_linux_host_leg_held",
                "owner": "CODE-HOST / Linux CI runner",
                "count": len(platform_holds),
                "detail": "Code Sensei macOS activation verified; Linux activation leg remains held for Linux runner execution.",
            }
        )

    total_verified = sum(c["verified"] for c in per_product_counts.values())
    total_held = sum(c["held"] for c in per_product_counts.values())
    return {
        "expected_cases": len(expected_ids),
        "present_cases": len(seen_ids),
        "verified_cases": total_verified,
        "held_cases": total_held,
        "per_product": per_product_counts,
        "platform_holds": platform_holds,
        "cases": [by_id[cid] for cid in expected_ids if cid in by_id],
    }


def _evaluate_en06(
    boundaries: Any,
    *,
    violations: list[dict[str, Any]],
    holds: list[dict[str, Any]],
) -> dict[str, Any]:
    require(type(boundaries) is dict, "invalid_boundaries_section")
    validate_closed_keys(boundaries, ("routes", "mutation_controls"), "invalid_boundaries_keys")
    routes = boundaries["routes"]
    mutations = boundaries["mutation_controls"]
    require(type(routes) is list and len(routes) >= len(PRODUCTS), "invalid_boundary_routes")
    require(type(mutations) is dict, "invalid_boundary_mutations")

    route_fields = (
        "product",
        "workflow",
        "transport",
        "tool_visibility",
        "output_sink",
        "support_state",
        "session_bound",
        "final_verifier_bound",
        "screened_digest_matches_transmitted",
        "request_refusal_sends",
        "response_refusal_unsafe_writes",
        "fallback_or_unprotected_retry",
        "positive_control_verified",
        "standalone_privacy_preserved",
        "note",
    )

    covered_products: set[str] = set()
    verified_products: set[str] = set()
    review_workflows: set[str] = set()
    supported_count = 0
    held_or_unsupported_count = 0

    for idx, entry in enumerate(routes):
        if type(entry) is not dict or set(entry.keys()) != set(route_fields):
            violations.append({"suite": "EN-06", "code": "invalid_boundary_row", "index": idx})
            continue
        product = entry["product"]
        workflow = entry["workflow"]
        transport = entry["transport"]
        state = entry["support_state"]
        if product not in PRODUCTS or state not in SUPPORT_STATES:
            violations.append({"suite": "EN-06", "code": "invalid_boundary_identity", "index": idx})
            continue
        covered_products.add(product)
        if product == "review-sensei":
            review_workflows.add(workflow)

        # Enforce closed allowlist of safe offline/loopback transports for verified states
        lowered_sink = str(entry["output_sink"]).lower()
        if state in ("verified_offline", "verified_loopback"):
            supported_count += 1
            verified_products.add(product)
            allowed_for_state = (
                VERIFIED_OFFLINE_TRANSPORTS
                if state == "verified_offline"
                else VERIFIED_LOOPBACK_TRANSPORTS
            )
            if (
                type(transport) is not str
                or transport not in VERIFIED_SAFE_TRANSPORTS
                or transport not in allowed_for_state
            ):
                violations.append(
                    {
                        "suite": "EN-06",
                        "code": "prohibited_transport_claimed_verified",
                        "product": product,
                        "workflow": workflow,
                        "transport": transport,
                    }
                )
            if "github_publish" in lowered_sink or "hosted_publish" in lowered_sink:
                violations.append(
                    {
                        "suite": "EN-06",
                        "code": "hosted_publication_claimed_verified",
                        "product": product,
                        "workflow": workflow,
                    }
                )
            if product == "qa-sensei" and "retry" in str(workflow).lower() and state != "verified_offline":
                violations.append(
                    {
                        "suite": "EN-06",
                        "code": "qa_retry_must_remain_offline",
                        "workflow": workflow,
                    }
                )
            for flag in (
                "session_bound",
                "final_verifier_bound",
                "screened_digest_matches_transmitted",
                "positive_control_verified",
                "standalone_privacy_preserved",
            ):
                if entry[flag] is not True:
                    violations.append(
                        {
                            "suite": "EN-06",
                            "code": f"boundary_{flag}_failed",
                            "product": product,
                            "workflow": workflow,
                        }
                    )
            if entry["request_refusal_sends"] != 0:
                violations.append(
                    {
                        "suite": "EN-06",
                        "code": "nonzero_sends_on_request_refusal",
                        "product": product,
                        "workflow": workflow,
                    }
                )
            if entry["response_refusal_unsafe_writes"] != 0:
                violations.append(
                    {
                        "suite": "EN-06",
                        "code": "nonzero_unsafe_writes_on_response_refusal",
                        "product": product,
                        "workflow": workflow,
                    }
                )
            if entry["fallback_or_unprotected_retry"] is not False:
                violations.append(
                    {
                        "suite": "EN-06",
                        "code": "fallback_or_unprotected_retry_detected",
                        "product": product,
                        "workflow": workflow,
                    }
                )
        else:
            held_or_unsupported_count += 1
            if entry["request_refusal_sends"] != 0 or entry["response_refusal_unsafe_writes"] != 0:
                violations.append(
                    {
                        "suite": "EN-06",
                        "code": "held_route_emitted_prohibited_effect",
                        "product": product,
                        "workflow": workflow,
                    }
                )

    missing_products = [p for p in PRODUCTS if p not in covered_products]
    if missing_products:
        violations.append({"suite": "EN-06", "code": "missing_boundary_products", "missing": missing_products})

    unverified_products = [p for p in PRODUCTS if p not in verified_products]
    if unverified_products:
        violations.append(
            {
                "suite": "EN-06",
                "code": "product_missing_verified_boundary_route",
                "missing": unverified_products,
            }
        )

    if not (any("review" in w.lower() for w in review_workflows) and any("decision" in w.lower() for w in review_workflows)):
        violations.append({"suite": "EN-06", "code": "review_and_decision_not_separated"})

    # Mutation controls per product
    mutation_summary: dict[str, int] = {}
    for product in PRODUCTS:
        pm = mutations.get(product)
        if type(pm) is not dict:
            violations.append({"suite": "EN-06", "code": "missing_mutation_controls", "product": product})
            continue
        passed = 0
        for name in BOUNDARY_MUTATIONS:
            ctrl = pm.get(name)
            if type(ctrl) is not dict or set(ctrl.keys()) != {
                "refused_before_effect",
                "prohibited_effects",
                "reason_code",
            }:
                violations.append(
                    {
                        "suite": "EN-06",
                        "code": "invalid_mutation_control",
                        "product": product,
                        "mutation": name,
                    }
                )
                continue
            if ctrl["refused_before_effect"] is not True or ctrl["prohibited_effects"] != 0:
                violations.append(
                    {
                        "suite": "EN-06",
                        "code": "boundary_mutation_not_blocked",
                        "product": product,
                        "mutation": name,
                    }
                )
            else:
                passed += 1
        mutation_summary[product] = passed

    if held_or_unsupported_count > 0:
        holds.append(
            {
                "suite": "EN-06",
                "code": "unsupported_or_held_routes_preserved",
                "count": held_or_unsupported_count,
                "detail": "Opaque native CLIs, live providers, and unverified hosted publishers remain explicitly disabled/held.",
            }
        )

    return {
        "total_routes": len(routes),
        "verified_routes": supported_count,
        "held_or_unsupported_routes": held_or_unsupported_count,
        "mutation_controls_passed": mutation_summary,
        "expected_mutations_per_product": len(BOUNDARY_MUTATIONS),
        "routes": routes,
    }


def _evaluate_en07(
    accounting: Any,
    *,
    violations: list[dict[str, Any]],
) -> dict[str, Any]:
    require(type(accounting) is dict, "invalid_accounting_section")
    summary: dict[str, Any] = {}
    expected_fields = (
        "original_task_id",
        "operation_id",
        "reservation_preceded_send",
        "denied_or_offline_charge_count",
        "attempts",
        "spend",
        "before_after_counters",
        "isolation_checks",
        "rollback",
        "unresolved_reconciliation_steps",
    )

    for product in PRODUCTS:
        entry = accounting.get(product)
        if type(entry) is not dict or set(entry.keys()) != set(expected_fields):
            violations.append({"suite": "EN-07", "code": "invalid_accounting_entry", "product": product})
            continue
        if not _check_non_empty_str(entry["original_task_id"]) or not _check_non_empty_str(
            entry["operation_id"]
        ):
            violations.append({"suite": "EN-07", "code": "missing_task_or_op_id", "product": product})
        if entry["reservation_preceded_send"] is not True:
            violations.append({"suite": "EN-07", "code": "missing_prior_reservation", "product": product})
        if entry["denied_or_offline_charge_count"] != 0:
            violations.append({"suite": "EN-07", "code": "fabricated_charge_on_denied_action", "product": product})

        # Attempts
        attempts = entry["attempts"]
        if type(attempts) is not dict or set(attempts.keys()) != set(ATTEMPT_CLASSES):
            violations.append({"suite": "EN-07", "code": "missing_attempt_classes", "product": product})
        else:
            for cls_name in ATTEMPT_CLASSES:
                item = attempts[cls_name]
                if type(item) is not dict or set(item.keys()) != {
                    "observed",
                    "settled_once",
                    "preserved_unresolved",
                }:
                    violations.append(
                        {"suite": "EN-07", "code": "invalid_attempt_record", "product": product, "attempt": cls_name}
                    )
                    continue
                if item["observed"] is not True:
                    violations.append(
                        {"suite": "EN-07", "code": "unobserved_attempt_class", "product": product, "attempt": cls_name}
                    )
                if cls_name in ("succeeded", "failed_billable") and item["settled_once"] is not True:
                    violations.append(
                        {"suite": "EN-07", "code": "usage_not_settled_once", "product": product, "attempt": cls_name}
                    )
                if cls_name == "unknown_delivery" and item["preserved_unresolved"] is not True:
                    violations.append(
                        {"suite": "EN-07", "code": "unknown_delivery_not_preserved", "product": product}
                    )

        # Spend separation (never zero-fill unknown spend!)
        spend = entry["spend"]
        spend_keys = (
            "known_measured_units",
            "estimated_units",
            "unknown_spend_count",
            "unknown_price_preserved",
            "unknown_spend_zero_filled",
            "review_decision_separated",
        )
        if type(spend) is not dict or set(spend.keys()) != set(spend_keys):
            violations.append({"suite": "EN-07", "code": "invalid_spend_section", "product": product})
        else:
            if not is_count(spend["known_measured_units"], optional=True) or not is_count(
                spend["estimated_units"], optional=True
            ):
                violations.append({"suite": "EN-07", "code": "invalid_spend_units", "product": product})
            if not is_count(spend["unknown_spend_count"]) or spend["unknown_spend_count"] < 1:
                violations.append(
                    {"suite": "EN-07", "code": "unknown_spend_not_exercised", "product": product}
                )
            if spend["unknown_price_preserved"] is not True or spend["unknown_spend_zero_filled"] is not False:
                violations.append(
                    {"suite": "EN-07", "code": "silent_zero_filled_unknown_spend", "product": product}
                )
            if product == "review-sensei" and spend["review_decision_separated"] is not True:
                violations.append(
                    {"suite": "EN-07", "code": "review_decision_accounting_not_separated", "product": product}
                )

        # Before/after counters and positive controls
        ba = entry["before_after_counters"]
        ba_keys = (
            "observer_active",
            "before",
            "after_first_attempt",
            "after_terminal_replay",
            "after_fresh_restart",
            "positive_control_per_counter",
        )
        replay_deltas: dict[str, int] = {}
        restart_deltas: dict[str, int] = {}
        if type(ba) is not dict or set(ba.keys()) != set(ba_keys):
            violations.append({"suite": "EN-07", "code": "invalid_before_after_counters", "product": product})
        else:
            if ba["observer_active"] is not True:
                violations.append({"suite": "EN-07", "code": "disabled_accounting_observer", "product": product})
            try:
                for snap_key in ("before", "after_first_attempt", "after_terminal_replay", "after_fresh_restart"):
                    validate_counter_map(ba[snap_key], f"invalid_{snap_key}_counters")
            except ActivationValidationError as exc:
                violations.append({"suite": "EN-07", "code": str(exc), "product": product})
            else:
                for c in EFFECT_COUNTERS:
                    r_delta = ba["after_terminal_replay"][c] - ba["after_first_attempt"][c]
                    f_delta = ba["after_fresh_restart"][c] - ba["after_first_attempt"][c]
                    replay_deltas[c] = r_delta
                    restart_deltas[c] = f_delta
                    if r_delta != 0:
                        violations.append(
                            {
                                "suite": "EN-07",
                                "code": "nonzero_terminal_replay_delta",
                                "product": product,
                                "counter": c,
                                "delta": r_delta,
                            }
                        )
                    if f_delta != 0:
                        violations.append(
                            {
                                "suite": "EN-07",
                                "code": "nonzero_fresh_restart_delta",
                                "product": product,
                                "counter": c,
                                "delta": f_delta,
                            }
                        )
            pos = ba["positive_control_per_counter"]
            if type(pos) is not dict or set(pos.keys()) != set(EFFECT_COUNTERS) or any(
                pos[c] is not True for c in EFFECT_COUNTERS
            ):
                violations.append(
                    {"suite": "EN-07", "code": "missing_positive_counter_control", "product": product}
                )

        # Isolation checks
        iso = entry["isolation_checks"]
        if type(iso) is not dict or set(iso.keys()) != set(ISOLATION_CHECK_KEYS) or any(
            iso[k] is not True for k in ISOLATION_CHECK_KEYS
        ):
            violations.append({"suite": "EN-07", "code": "isolation_check_failed", "product": product})

        # Rollback checks
        rb = entry["rollback"]
        if type(rb) is not dict or set(rb.keys()) != set(ROLLBACK_CHECK_KEYS) or any(
            rb[k] is not True for k in ROLLBACK_CHECK_KEYS
        ):
            violations.append({"suite": "EN-07", "code": "rollback_preservation_failed", "product": product})

        # Unresolved reconciliation steps
        steps = entry["unresolved_reconciliation_steps"]
        if type(steps) is not list or not steps:
            violations.append(
                {"suite": "EN-07", "code": "missing_reconciliation_steps", "product": product}
            )
        else:
            for step in steps:
                if (
                    type(step) is not dict
                    or set(step.keys()) != {"state", "required_action"}
                    or not _check_non_empty_str(step["state"])
                    or not _check_non_empty_str(step["required_action"])
                ):
                    violations.append(
                        {"suite": "EN-07", "code": "invalid_reconciliation_step", "product": product}
                    )

        summary[product] = {
            "original_task_id": entry["original_task_id"],
            "operation_id": entry["operation_id"],
            "known_measured_units": spend.get("known_measured_units") if type(spend) is dict else None,
            "estimated_units": spend.get("estimated_units") if type(spend) is dict else None,
            "unknown_spend_count": spend.get("unknown_spend_count") if type(spend) is dict else None,
            "replay_deltas": replay_deltas,
            "restart_deltas": restart_deltas,
            "reconciliation_steps_count": len(steps) if type(steps) is list else 0,
        }
    return {"per_product": summary, "products_verified": len(summary)}


def _evaluate_en08(
    distribution: Any,
    builds: dict[str, Any],
    *,
    violations: list[dict[str, Any]],
    holds: list[dict[str, Any]],
) -> dict[str, Any]:
    require(type(distribution) is dict, "invalid_distribution_section")
    validate_closed_keys(
        distribution,
        ("artifacts", "install_matrix", "hosted_and_ci_wiring", "independent_gates", "rollout_plan"),
        "invalid_distribution_keys",
    )

    # 1. Artifact digest reconciliation
    artifacts = distribution["artifacts"]
    require(type(artifacts) is dict, "invalid_distribution_artifacts")
    for dist in DISTRIBUTIONS:
        art = artifacts.get(dist)
        art_keys = (
            "wheel_sha256",
            "sdist_sha256",
            "version",
            "revision",
            "same_version_collision_risk",
            "release_pin_guidance",
            "en05_06_07_digest_reconciled",
        )
        if type(art) is not dict or set(art.keys()) != set(art_keys):
            violations.append({"suite": "EN-08", "code": "invalid_artifact_record", "distribution": dist})
            continue
        build = builds.get(dist)
        if build and (
            art["wheel_sha256"] != build["wheel_sha256"]
            or art["revision"] != build["revision"]
            or art["version"] != build["version"]
        ):
            violations.append(
                {"suite": "EN-08", "code": "artifact_build_digest_mismatch", "distribution": dist}
            )
        if art["en05_06_07_digest_reconciled"] is not True:
            violations.append(
                {"suite": "EN-08", "code": "en05_06_07_digests_unreconciled", "distribution": dist}
            )
        if not _check_non_empty_str(art["release_pin_guidance"]):
            violations.append(
                {"suite": "EN-08", "code": "missing_release_pin_guidance", "distribution": dist}
            )

    # 2. Install/upgrade/rollback matrix
    install_matrix = distribution["install_matrix"]
    require(type(install_matrix) is dict, "invalid_install_matrix")
    install_counts: dict[str, int] = {}
    for product in PRODUCTS:
        checks = install_matrix.get(product)
        if type(checks) is not dict or set(checks.keys()) != set(INSTALL_CHECK_NAMES):
            violations.append({"suite": "EN-08", "code": "incomplete_install_matrix", "product": product})
            continue
        passed = 0
        for check_name in INSTALL_CHECK_NAMES:
            if checks[check_name] is not True:
                violations.append(
                    {
                        "suite": "EN-08",
                        "code": f"install_check_failed:{check_name}",
                        "product": product,
                    }
                )
            else:
                passed += 1
        install_counts[product] = passed

    # 3. Hosted / CI trusted configuration wiring
    hosted = distribution["hosted_and_ci_wiring"]
    require(type(hosted) is dict, "invalid_hosted_wiring")
    for product in PRODUCTS:
        row = hosted.get(product)
        h_keys = (
            "trusted_config_only",
            "pr_self_enable_refused",
            "credential_disclosure_blocked",
            "publisher_activation_blocked",
            "status",
        )
        if type(row) is not dict or set(row.keys()) != set(h_keys):
            violations.append({"suite": "EN-08", "code": "invalid_hosted_wiring_row", "product": product})
            continue
        if row["status"] not in HOSTED_WIRING_STATES:
            violations.append({"suite": "EN-08", "code": "invalid_hosted_wiring_status", "product": product})
        for flag in (
            "trusted_config_only",
            "pr_self_enable_refused",
            "credential_disclosure_blocked",
            "publisher_activation_blocked",
        ):
            if row[flag] is not True:
                violations.append(
                    {"suite": "EN-08", "code": f"hosted_guard_failed:{flag}", "product": product}
                )

    # 4. Independent gates (live providers & hosted publication MUST stay held)
    gates = distribution["independent_gates"]
    require(type(gates) is dict, "invalid_independent_gates")
    if set(gates.keys()) != set(INDEPENDENT_GATE_KEYS):
        violations.append(
            {
                "suite": "EN-08",
                "code": "incomplete_independent_gates",
                "detail": sorted(set(gates.keys()) ^ set(INDEPENDENT_GATE_KEYS)),
            }
        )
    else:
        for gate_name in INDEPENDENT_GATE_KEYS:
            g = gates[gate_name]
            if type(g) is not dict or set(g.keys()) != {"status", "owner", "next_action"}:
                violations.append({"suite": "EN-08", "code": "invalid_gate_record", "gate": gate_name})
                continue
            if gate_name in ALWAYS_HELD_GATES and g["status"] != "held":
                violations.append(
                    {
                        "suite": "EN-08",
                        "code": "prohibited_gate_not_held",
                        "gate": gate_name,
                        "status": g["status"],
                    }
                )
            if g["status"] in ("held", "unverified"):
                holds.append(
                    {
                        "suite": "EN-08",
                        "code": f"independent_gate_{g['status']}:{gate_name}",
                        "owner": g["owner"],
                        "next_action": g["next_action"],
                    }
                )

    # 5. Rollout plan
    rollout = distribution["rollout_plan"]
    if (
        type(rollout) is not dict
        or set(rollout.keys()) != {"offline_pilot_steps", "per_workflow_rollback"}
        or type(rollout["offline_pilot_steps"]) is not list
        or not rollout["offline_pilot_steps"]
        or type(rollout["per_workflow_rollback"]) is not dict
        or set(rollout["per_workflow_rollback"].keys()) != set(PRODUCTS)
    ):
        violations.append({"suite": "EN-08", "code": "invalid_rollout_plan"})

    return {
        "install_checks_passed": install_counts,
        "expected_install_checks_per_product": len(INSTALL_CHECK_NAMES),
        "hosted_and_ci_wiring": hosted,
        "independent_gates": gates,
        "rollout_plan": rollout,
    }


def _is_blocking_pilot_hold(hold: dict[str, Any]) -> bool:
    code = str(hold.get("code", ""))
    return not (
        code.startswith(
            ("independent_gate_held:live_provider_inference", "independent_gate_held:hosted_publication")
        )
        or code == "unsupported_or_held_routes_preserved"
    )


def finalize_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """Reconcile decision/exit_code from violations and holds, then compute manifest_digest."""
    violations = manifest.get("violations", [])
    holds = manifest.get("holds", [])
    blocking_pilot_holds = [h for h in holds if _is_blocking_pilot_hold(h)]

    if violations:
        manifest["decision"] = "invalid"
        manifest["exit_code"] = 2
    elif blocking_pilot_holds:
        manifest["decision"] = "held_offline_pilot_candidate"
        manifest["exit_code"] = 3
    else:
        manifest["decision"] = "ready_for_offline_pilot"
        manifest["exit_code"] = 0

    manifest.pop("manifest_digest", None)
    manifest["manifest_digest"] = canonical_digest(manifest)
    return manifest


def evaluate_campaign(
    document: dict[str, Any],
    *,
    input_path: str | Path | None = None,
    wheel_paths: dict[str, str | Path] | None = None,
) -> dict[str, Any]:
    """Validate and evaluate a complete EN-05..EN-08 activation campaign document."""
    require(type(document) is dict, "invalid_campaign_root")
    expected_top = (
        "schema",
        "campaign_id",
        "python_version",
        "host_platform",
        "candidate_notice",
        "builds",
        "activation_cases",
        "boundaries",
        "accounting",
        "distribution",
    )
    validate_closed_keys(document, expected_top, "invalid_campaign_top_keys")
    require(document["schema"] == INPUT_SCHEMA, "unsupported_campaign_schema")
    require(_check_non_empty_str(document["campaign_id"]), "invalid_campaign_id")
    require(_check_non_empty_str(document["python_version"]), "invalid_python_version")
    require(document["host_platform"] in PLATFORMS, "invalid_host_platform")
    require(_check_non_empty_str(document["candidate_notice"]), "invalid_candidate_notice")

    violations: list[dict[str, Any]] = []
    holds: list[dict[str, Any]] = []

    redaction_issues = scan_redaction_hygiene(document)
    for issue in redaction_issues:
        violations.append({"suite": "hygiene", "code": issue})

    builds_eval = _evaluate_builds(
        document["builds"],
        wheel_paths=wheel_paths,
        violations=violations,
        holds=holds,
    )
    en05 = _evaluate_en05(
        document["activation_cases"],
        builds_eval,
        violations=violations,
        holds=holds,
    )
    en06 = _evaluate_en06(
        document["boundaries"],
        violations=violations,
        holds=holds,
    )
    en07 = _evaluate_en07(
        document["accounting"],
        violations=violations,
    )
    en08 = _evaluate_en08(
        document["distribution"],
        builds_eval,
        violations=violations,
        holds=holds,
    )

    input_label = Path(input_path).name if input_path is not None else "campaign-input.json"
    rerun_command = (
        f"python3.14 -B -m evaluation.activation --input {input_label} "
        "--out-manifest activation-manifest.json --out-summary activation-summary.md --run-controls"
    )

    manifest = {
        "schema": MANIFEST_SCHEMA,
        "campaign_id": document["campaign_id"],
        "input_digest": canonical_digest(document),
        "python_version": document["python_version"],
        "host_platform": document["host_platform"],
        "candidate_notice": document["candidate_notice"],
        "decision": "invalid",
        "exit_code": 2,
        "dispatch_authority": False,
        "live_provider_authority": False,
        "hosted_publication_authority": False,
        "rerun_command": rerun_command,
        "builds": builds_eval,
        "en05": en05,
        "en06": en06,
        "en07": en07,
        "en08": en08,
        "violations": violations,
        "holds": holds,
    }
    return finalize_manifest(manifest)
