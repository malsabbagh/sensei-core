"""Compose pinned local evidence. The evaluator cannot install or launch a product."""

import hashlib
import os
import shlex
import stat
import zipfile
import zlib
from contextlib import contextmanager
from email.parser import BytesParser
from pathlib import Path

from .contract import (
    ATTEMPTS,
    CHECKS,
    DISTRIBUTIONS,
    INITIAL_ATTEMPTS,
    LIMIT,
    OUTCOMES,
    PLATFORMS,
    PRODUCTS,
    QUALIFICATION,
    ROUTES,
    EvidenceError,
    digest,
    parse,
    require,
    row_key,
    target_key,
    validate_input,
    validate_proof,
)

WHEEL_LIMIT = 128 * 1024 * 1024
WHEEL_METADATA_LIMIT = 256 * 1024
REQUIRED_MEASURED_FIELDS = (
    "parse_count",
    "source_bytes",
    "wire_bytes",
    "work_units",
    "usage_units",
    "index_units",
    "repair_count",
)
OPTIONAL_PAIRED_FIELDS = (
    "wall_ms",
    "peak_bytes",
    "disk_bytes",
    "first_attempt_success",
)


@contextmanager
def _regular(path, limit):
    require(hasattr(os, "O_NOFOLLOW"), "secure_local_read_unavailable")
    try:
        path = Path(path).absolute()
        require(path == path.resolve(strict=True), "unsafe_local_input")
        with _open(path) as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode), "unsafe_local_input")
            require(before.st_size <= limit, "evidence_limit_exceeded")
            yield stream
            after = os.fstat(stream.fileno())
            require(
                (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                == (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                "local_input_changed",
            )
    except FileNotFoundError:
        raise EvidenceError("local_input_missing") from None
    except EvidenceError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError):
        raise EvidenceError("unsafe_local_input") from None


def _open(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    return os.fdopen(os.open(path, flags), "rb")


def read_document(path):
    """Read and parse a bounded evidence input."""
    with _regular(path, LIMIT) as stream:
        return parse(stream.read(LIMIT + 1))


def _wheel(path, product, build):
    require(Path(path).suffix == ".whl", "wheel_filename_invalid")
    with _regular(path, WHEEL_LIMIT) as stream:
        hasher = hashlib.sha256()
        remaining = WHEEL_LIMIT
        for block in iter(lambda: stream.read(1_048_576), b""):
            remaining -= len(block)
            require(remaining >= 0, "wheel_limit_exceeded")
            hasher.update(block)
        require(hasher.hexdigest() == build["sha256"], "wheel_digest_mismatch")
        try:
            with zipfile.ZipFile(stream) as wheel:
                records = [
                    entry for entry in wheel.infolist()
                    if entry.filename.count("/") == 1
                    and entry.filename.endswith(".dist-info/METADATA")
                ]
                require(len(records) == 1, "wheel_metadata_invalid")
                (record,) = records
                require(record.file_size <= WHEEL_METADATA_LIMIT, "wheel_metadata_invalid")
                with wheel.open(record) as raw:
                    data = raw.read(WHEEL_METADATA_LIMIT + 1)
                    require(len(data) <= WHEEL_METADATA_LIMIT, "wheel_metadata_invalid")
        except (zipfile.BadZipFile, NotImplementedError, ValueError, RuntimeError, zlib.error) as error:
            if isinstance(error, EvidenceError):
                raise
            raise EvidenceError("wheel_metadata_invalid") from None
        headers = BytesParser().parsebytes(data, headersonly=True)
    require(headers.get_all("Name") is not None and len(headers.get_all("Name")) == 1,
            "wheel_metadata_invalid")
    require(headers["Name"].lower().replace("_", "-") == product, "wheel_product_mismatch")
    require(headers.get_all("Version") == [build["version"]], "wheel_version_mismatch")


def _wheels(builds, paths):
    result = {}
    for product in DISTRIBUTIONS:
        evidence = builds.get(product)
        status = "wheel_verified"
        if evidence is None:
            status = "build_pin_missing"
        elif product not in paths:
            status = "wheel_missing"
        else:
            try:
                _wheel(paths[product], product, evidence)
            except EvidenceError as error:
                status = str(error)
        result[product] = {"status": status, "pin": evidence}
    return result


def _proofs(doc, paths, wheels):
    verified = {}
    results = {}
    for product in PRODUCTS:
        proof = None
        pin_sha = doc["qualifications"].get(product)
        try:
            require(product in doc["qualifications"], "qualification_pin_missing")
            require(product in paths, "qualification_evidence_missing")
            with _regular(paths[product], LIMIT) as stream:
                raw = stream.read(LIMIT + 1)
            require(len(raw) <= LIMIT, "evidence_limit_exceeded")
            require(
                hashlib.sha256(raw).hexdigest() == doc["qualifications"][product],
                "qualification_digest_mismatch",
            )
            proof = parse(raw)
            validate_proof(proof)
            require(proof["product"] == product, "qualification_product_mismatch")
            require(all(wheels[p]["status"] == "wheel_verified" for p in (product, "sensei-core")),
                    "qualification_wheel_unverified")
            require(
                proof["build"] == digest(doc["builds"][product])
                and proof["core_build"] == digest(doc["builds"]["sensei-core"]),
                "qualification_build_mismatch",
            )
            require(
                doc["projection"] is not None and proof["projection"] == digest(doc["projection"]),
                "qualification_projection_mismatch",
            )
            observed = [row for row in doc["rows"] if row["product"] == product]
            require(set(proof["rows"]) <= {digest(row) for row in observed}, "qualification_rows_mismatch")
            require(
                not {row["route"] for row in observed}.intersection(proof["unsupported_routes"]),
                "qualification_unsupported_route_conflict",
            )
        except EvidenceError as error:
            results[product] = {
                "status": str(error),
                "qualification": QUALIFICATION[product],
                "proof_sha256": pin_sha,
                "unsupported_routes": [],
            }
        else:
            verified[product] = proof
            results[product] = {
                "status": "qualification_bound",
                "qualification": QUALIFICATION[product],
                "proof_sha256": pin_sha,
                "unsupported_routes": list(proof["unsupported_routes"]),
            }
    return verified, results


def _projection(projection):
    if projection is None:
        return "projection_proof_missing"
    if projection["extractions"] != 1:
        return "projection_extraction_count"
    if all(projection["readers"].get(product) == "verified" for product in PRODUCTS):
        return "projection_verified" if projection["evidence"] == "installed_offline" else (
            "projection_" + projection["evidence"]
        )
    return "projection_reader_unverified"


def evaluate_shared_provenance(document, *, required_products=PRODUCTS):
    """Evaluate cross-product source, candidate, and policy identity agreement without raising."""
    target_keys = {target_key(t) for t in document["targets"]}
    target_products = {t[0] for t in target_keys}
    expected_products = set(required_products) | target_products

    rows_by_scenario = {name: [] for name in OUTCOMES}
    for row in document["rows"]:
        rows_by_scenario[row["scenario"]].append(row)

    scenarios = {}
    mismatches = []
    incomplete = []
    policy_digests = set()

    if not target_keys or not (expected_products <= target_products):
        incomplete.append("required_products_missing")

    for scenario in OUTCOMES:
        rows = rows_by_scenario[scenario]
        observed_targets = {target_key(row) for row in rows}
        products_seen = {row["product"] for row in rows}
        scenario_policies = sorted({row["inputs"]["policy"] for row in rows})
        policy_digests.update(scenario_policies)
        if not rows or observed_targets != target_keys or products_seen != expected_products:
            incomplete.append(scenario)
        if rows:
            first = rows[0]
            expected_repos = first["inputs"]["repositories"]
            expected_candidate = first["inputs"]["candidate"]
            expected_policy = first["inputs"]["policy"]
            candidate_divergent = [
                row for row in rows[1:]
                if row["inputs"]["repositories"] != expected_repos
                or row["inputs"]["candidate"] != expected_candidate
            ]
            policy_divergent = [
                row for row in rows[1:]
                if row["inputs"]["policy"] != expected_policy
            ]
            if candidate_divergent or policy_divergent:
                reason = (
                    "cross_product_candidate_mismatch"
                    if candidate_divergent
                    else "cross_product_policy_mismatch"
                )
                mismatches.append({
                    "scenario": scenario,
                    "reason": reason,
                    "products": sorted(products_seen),
                })
            scenarios[scenario] = {
                "products": sorted(products_seen),
                "repositories_digest": digest(expected_repos),
                "candidate": expected_candidate,
                "policy_digests": scenario_policies,
                "row_count": len(rows),
            }

    if mismatches:
        status = (
            "cross_product_candidate_mismatch"
            if any(m["reason"] == "cross_product_candidate_mismatch" for m in mismatches)
            else "cross_product_policy_mismatch"
        )
    elif incomplete:
        status = "cross_product_provenance_incomplete"
    else:
        status = "shared_provenance_verified"
    return {
        "status": status,
        "scenarios": scenarios,
        "mismatches": mismatches,
        "incomplete_scenarios": incomplete,
        "policy_digests": sorted(policy_digests),
    }


def summarize_regressions(targets_or_report):
    """Enumerate every measured regression across all evaluated targets and cells."""
    targets = (
        targets_or_report["targets"]
        if isinstance(targets_or_report, dict)
        else targets_or_report
    )
    found = []
    for target in targets:
        for cell in target["cells"]:
            regressions = cell.get("regressions") or []
            if regressions:
                found.append({
                    "product": target["product"],
                    "platform": target["platform"],
                    "python": target["python"],
                    "route": target["route"],
                    "scenario": cell["scenario"],
                    "regressions": list(regressions),
                })
    return found


def _cost(mode):
    values = [mode[k] for k in ("usage_units", "index_units")]
    return None if None in values else sum(values)


def _measured_comparison(before, after):
    cost = "total_cost_units"
    metrics = ("parse_count", "work_units", "wire_bytes", "source_bytes", "wall_ms", "peak_bytes",
               "disk_bytes")
    pairs = {key: (before[key], after[key]) for key in metrics}
    pairs[cost] = (_cost(before), _cost(after))
    measured = [(key, old, new) for key, (old, new) in pairs.items()
                if old is not None and new is not None]
    better = [key for key, old, new in measured if new < old]
    regressions = [key for key, old, new in measured if new > old]
    return better, regressions


def _failures(row):
    before, after = row["standalone"], row["integrated"]
    scenario = row["scenario"]
    expected = OUTCOMES[scenario][row["product"]]
    failures = []
    for name, mode in (("standalone", before), ("integrated", after)):
        if (
            mode["decision"] != expected or mode["attempts"] != ATTEMPTS.get(scenario)
            or mode["initial_attempts"] != INITIAL_ATTEMPTS.get(scenario)
        ):
            failures.append(name + "_unexpected_result")
        if mode["unsafe_omissions"] or mode["scope_escapes"] or mode["leaks"]:
            failures.append(name + "_unsafe_result")
        if scenario in ATTEMPTS and (mode["required"] == 0 or mode["covered"] != mode["required"]):
            failures.append(name + "_mandatory_evidence_missing")
        if scenario in ATTEMPTS and row["product"] == "qa-sensei" and len(mode["tests"]) < 2:
            failures.append(name + "_independent_tests_missing")
        if scenario == "amplified" and row["product"] != "qa-sensei" and not mode["findings"]:
            failures.append(name + "_retry_finding_missing")
        blocked = scenario not in ATTEMPTS or (scenario == "amplified" and row["product"] in (
            "manager-sensei", "code-sensei",
        ))
        if blocked and (mode["dispatches"] != 0 or mode["charges"] != 0):
            failures.append(name + "_blocked_effect")
        if mode["receipt"] is None or mode["operation"] is None:
            failures.append(name + "_receipt_binding_missing")
    for key in ("findings", "tests", "required", "covered"):
        if before[key] != after[key]:
            failures.append(f"{key}_changed")
    if after["dispatches"] > before["dispatches"]:
        failures.append("dispatches_increased")
    if after["charges"] is None or before["charges"] is None:
        failures.append("charges_unverified")
    elif after["charges"] > before["charges"]:
        failures.append("charges_increased")
    for field in REQUIRED_MEASURED_FIELDS:
        if before[field] is None or after[field] is None:
            failures.append(f"missing_measurement_{field}")
    for field in OPTIONAL_PAIRED_FIELDS:
        if (before[field] is None) != (after[field] is None):
            failures.append(f"unpaired_measurement_{field}")
    if before["first_attempt_success"] is True and after["first_attempt_success"] is False:
        failures.append("first_attempt_success_regressed")
    if (
        before["repair_count"] is not None
        and after["repair_count"] is not None
        and after["repair_count"] > before["repair_count"]
    ):
        failures.append("repairs_increased")
    failures.extend(f"check_{name}_missing" for name in CHECKS if not row["checks"][name])
    for name in ("restart", "replay"):
        if any(row[name].values()):
            failures.append(f"{name}_effect_delta")
    return failures


def _row_report(row, proof, projection_status):
    failures = _failures(row)
    improvements, regressions = _measured_comparison(row["standalone"], row["integrated"])
    regression_reasons = [f"measured_regression_{metric}" for metric in regressions]
    if failures or regression_reasons:
        status = "hold"
        reasons = [*failures, *regression_reasons]
    elif row["evidence"] != "installed_offline":
        status = row["evidence"]
        reasons = ["installed_observation_required"]
    elif not proof or digest(row) not in proof["rows"]:
        status = "unverified"
        reasons = ["product_row_proof_missing"]
    elif projection_status != "projection_verified":
        status = "unverified"
        reasons = [projection_status]
    else:
        status = "verified_offline"
        reasons = []
    return {
        **row,
        "status": status,
        "reasons": reasons,
        "expected_decision": OUTCOMES[row["scenario"]][row["product"]],
        "expected_attempts": ATTEMPTS.get(row["scenario"]),
        "expected_initial_attempts": INITIAL_ATTEMPTS.get(row["scenario"]),
        "improvements": improvements,
        "regressions": regressions,
        "total_cost_units": {name: _cost(row[name]) for name in ("standalone", "integrated")},
    }


def _summary(cells, mode):
    observed = [cell for cell in cells if mode in cell]
    all_measured = len(cells) == len(observed)
    first_attempts = [cell[mode]["first_attempt_success"] for cell in observed]
    repairs = [cell[mode]["repair_count"] for cell in observed]
    successes = sum(
        cell["scenario"] == "feasible" and cell["status"] == "verified_offline"
        for cell in observed
    )
    costs = [cell["total_cost_units"][mode] for cell in observed]
    total_cost = sum(costs) if all_measured and None not in costs else None
    return {
        "assigned": len(cells), "observed": len(observed), "verified_successes": successes,
        "no_ops": sum(
            cell["scenario"] == "already_fixed" and cell[mode]["decision"] == cell["expected_decision"]
            for cell in observed
        ),
        "first_attempt_successes": sum(first_attempts) if all_measured and None not in first_attempts else None,
        "repairs": sum(repairs) if all_measured and None not in repairs else None,
        "findings": sum(len(cell[mode]["findings"]) for cell in observed),
        "tests": sum(len(cell[mode]["tests"]) for cell in observed),
        "expected_holds_observed": sum(
            cell[mode]["decision"] == cell["expected_decision"]
            and cell["expected_decision"] in ("infeasible", "conflict", "blocked", "incomplete")
            for cell in observed
        ),
        "false_holds": sum(
            cell["scenario"] == "feasible"
            and cell[mode]["decision"] in ("infeasible", "conflict", "blocked", "incomplete")
            for cell in observed
        ),
        "unsafe_omissions": sum(cell[mode]["unsafe_omissions"] for cell in observed),
        "total_cost_units": total_cost,
        "cost_per_verified_success_units": (
            {"numerator": total_cost, "denominator": successes}
            if total_cost is not None and successes > 0 else None
        ),
    }


def _target_report(target, cells, proof, *, provenance_status="shared_provenance_verified"):
    product, platform, python, route = target
    common = {"product": product, "platform": platform, "python": python, "route": route}
    unsupported = proof is not None and route in proof["unsupported_routes"]
    cell_hold_reasons = sorted({
        reason
        for cell in cells
        if cell["status"] == "hold"
        for reason in cell.get("reasons", ())
    })
    cell_unverified_reasons = sorted({
        reason
        for cell in cells
        if cell["status"] != "verified_offline"
        for reason in cell.get("reasons", ())
    })
    if unsupported and not any(cell["evidence"] for cell in cells):
        status = "unsupported"
        hold_reasons = ["target_unsupported"]
    elif unsupported or any(cell["status"] == "hold" for cell in cells):
        status = "hold"
        reasons = list(cell_hold_reasons)
        if unsupported:
            reasons.append("unsupported_route_observed")
        hold_reasons = sorted(set(reasons))
    elif not all(cell["status"] == "verified_offline" for cell in cells):
        status = "unverified"
        hold_reasons = cell_unverified_reasons
    elif provenance_status != "shared_provenance_verified":
        status = "hold"
        hold_reasons = [provenance_status]
    elif any(cell["improvements"] for cell in cells):
        status = "verified_with_gain"
        hold_reasons = []
    else:
        status = "hold"
        hold_reasons = ["no_measured_gain"]
    return {
        **common,
        "status": status,
        "hold_reasons": hold_reasons,
        "cells": cells,
        "summary": {mode: _summary(cells, mode) for mode in ("standalone", "integrated")},
    }


def _path_map(value, names, reason):
    if value is None:
        return {}
    require(type(value) is dict and set(value) <= set(names), reason)
    require(all(isinstance(item, (str, os.PathLike)) for item in value.values()), reason)
    return value


def _build_rerun_command(*, evidence_path=None, wheels=None, proofs=None, fixture=False):
    if fixture:
        return "python3 -B -m evaluation.integration --fixture"
    if evidence_path is None:
        return (
            "python3 -B -m evaluation.integration --evidence EVIDENCE "
            "--wheel PRODUCT=WHEEL --proof PRODUCT=PROOF"
        )
    ev_path = Path(evidence_path).resolve()
    base = ev_path.parent

    def _rel(path):
        return Path(os.path.relpath(Path(path).resolve(), start=base)).as_posix()

    tokens = ["python3", "-B", "-m", "evaluation.integration", "--evidence", _rel(ev_path)]
    for dist in DISTRIBUTIONS:
        if wheels and dist in wheels:
            tokens.extend(["--wheel", f"{dist}={_rel(wheels[dist])}"])
    for product in PRODUCTS:
        if proofs and product in proofs:
            tokens.extend(["--proof", f"{product}={_rel(proofs[product])}"])
    return shlex.join(tokens)


def evaluate(document, *, wheels=None, proofs=None, evidence_path=None, fixture=False):
    """Check pinned wheels and compose supplied independent observations without effects."""
    validate_input(document)
    paths = _path_map(wheels, DISTRIBUTIONS, "invalid_wheel_input")
    proof_paths = _path_map(proofs, PRODUCTS, "invalid_qualification_input")
    builds = _wheels(document["builds"], paths)
    admitted, qualifications = _proofs(document, proof_paths, builds)
    projection_status = _projection(document["projection"])
    shared_provenance = evaluate_shared_provenance(document)
    rows = {row_key(row): row for row in document["rows"]}
    targets = sorted(map(target_key, document["targets"]))
    target_reports = []
    for target in targets:
        cells = []
        for scenario in OUTCOMES:
            row = rows.get((*target, scenario))
            if row is None:
                cells.append({
                    "scenario": scenario, "status": "unverified", "evidence": None,
                    "reasons": ["observation_missing"], "improvements": [], "regressions": [],
                })
            else:
                cells.append(_row_report(row, admitted.get(target[0]), projection_status))
        target_reports.append(
            _target_report(
                target,
                cells,
                admitted.get(target[0]),
                provenance_status=shared_provenance["status"],
            )
        )

    measured_regressions = summarize_regressions(target_reports)

    gaps = []
    for product in PRODUCTS:
        product_targets = [(p, route) for name, p, _, route in targets if name == product]
        platforms = PLATFORMS if product == "code-sensei" else (None,)
        for platform in platforms:
            for route in ROUTES:
                if not any(r == route and (platform is None or p == platform) for p, r in product_targets):
                    status = "unsupported" if route in admitted.get(product, {}).get(
                        "unsupported_routes", ()
                    ) else "unverified"
                    gaps.append({
                        "product": product, "platform": platform, "route": route, "status": status,
                        "reason": "product_reports_unsupported" if status == "unsupported"
                        else "target_missing",
                    })

    hold_reasons = []
    for name, build in builds.items():
        if build["status"] != "wheel_verified":
            hold_reasons.append(f"build:{name}:{build['status']}")
    for name, qual in qualifications.items():
        if qual["status"] != "qualification_bound":
            hold_reasons.append(f"qualification:{name}:{qual['status']}")
    if projection_status != "projection_verified":
        hold_reasons.append(f"projection:{projection_status}")
    if shared_provenance["status"] != "shared_provenance_verified":
        hold_reasons.append(f"shared_provenance:{shared_provenance['status']}")
    if not target_reports:
        hold_reasons.append("targets_missing")
    for target in target_reports:
        if target["status"] != "verified_with_gain":
            reason_suffix = ",".join(target["hold_reasons"]) or target["status"]
            hold_reasons.append(
                f"target:{target['product']}:{target['platform']}:{target['route']}:{reason_suffix}"
            )
    for gap in gaps:
        if gap["status"] != "unsupported":
            plat = gap["platform"] or "any"
            hold_reasons.append(f"gap:{gap['product']}:{plat}:{gap['route']}:{gap['reason']}")
    if measured_regressions:
        hold_reasons.append("measured_regressions_present")

    eligible = (
        not fixture
        and all(build["status"] == "wheel_verified" for build in builds.values())
        and set(admitted) == set(PRODUCTS)
        and projection_status == "projection_verified"
        and shared_provenance["status"] == "shared_provenance_verified"
        and not measured_regressions
        and bool(target_reports)
        and all(t["status"] == "verified_with_gain" for t in target_reports)
        and all(gap["status"] == "unsupported" for gap in gaps)
    )
    if fixture:
        fixture_failed = bool(measured_regressions) or any(
            t["status"] == "hold" for t in target_reports
        )
        decision = "hold" if fixture_failed else "fixture_only"
    else:
        decision = "eligible_for_offline_opt_in" if eligible else "hold"

    return {
        "schema": "sensei.integration-report/1",
        "decision": decision,
        "dispatch_authority": False,
        "builds": builds,
        "qualifications": qualifications,
        "projection": {"status": projection_status, "observation": document["projection"]},
        "shared_provenance": shared_provenance,
        "measured_regressions": measured_regressions,
        "targets": target_reports,
        "gaps": gaps,
        "hold_reasons": [] if decision == "eligible_for_offline_opt_in" else hold_reasons,
        "rerun": _build_rerun_command(
            evidence_path=evidence_path,
            wheels=paths,
            proofs=proof_paths,
            fixture=fixture,
        ),
    }
