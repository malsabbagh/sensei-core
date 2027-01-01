"""Compose product-owned W3 evidence with independent cross-product provenance checks."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

from .contract import (
    DISTRIBUTIONS,
    OUTCOMES,
    PRODUCTS,
    SCHEMA,
    EvidenceError,
    canonical,
    digest,
    parse,
    require,
    row_key,
    target_key,
    validate_input,
    validate_proof,
)
from .matrix import _regular, evaluate, read_document


def _parse_kv(items, allowed):
    result = {}
    for item in items:
        name, sep, value = item.partition("=")
        require(sep and name in allowed and value and name not in result, "invalid_local_input")
        result[name] = Path(value).resolve()
    return result


def verify_shared_provenance(document, *, required_products=PRODUCTS):
    """Verify cross-product source and candidate identity agreement outside matrix.evaluate()."""
    validate_input(document)
    target_keys = {target_key(t) for t in document["targets"]}
    target_products = {t[0] for t in target_keys}
    expected_products = set(required_products) | target_products
    require(bool(target_keys), "cross_product_provenance_incomplete")
    require(expected_products <= target_products, "cross_product_provenance_incomplete")

    rows_by_scenario = {name: [] for name in OUTCOMES}
    for row in document["rows"]:
        rows_by_scenario[row["scenario"]].append(row)

    scenario_pins = {}
    for scenario in OUTCOMES:
        rows = rows_by_scenario[scenario]
        observed_targets = {target_key(row) for row in rows}
        require(observed_targets == target_keys, "cross_product_provenance_incomplete")
        products_seen = {row["product"] for row in rows}
        require(products_seen == expected_products, "cross_product_provenance_incomplete")
        first = rows[0]
        expected_repos = first["inputs"]["repositories"]
        expected_candidate = first["inputs"]["candidate"]
        for row in rows[1:]:
            require(
                row["inputs"]["repositories"] == expected_repos
                and row["inputs"]["candidate"] == expected_candidate,
                "cross_product_candidate_mismatch",
            )
        scenario_pins[scenario] = {
            "products": sorted(products_seen),
            "repositories_digest": digest(expected_repos),
            "candidate": expected_candidate,
            "row_count": len(rows),
        }
    return {
        "status": "shared_provenance_verified",
        "scenarios": scenario_pins,
    }


def summarize_regressions(report):
    """Enumerate every measured regression across all evaluated targets and cells."""
    found = []
    for target in report["targets"]:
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


def compose_document(*, builds, projection, proof_paths, row_paths):
    """Assemble sensei.integration-input/1 without altering original owner proof bytes."""
    require(set(proof_paths) == set(PRODUCTS), "qualification_evidence_missing")
    require(set(row_paths) == set(PRODUCTS), "product_rows_missing")
    qualifications = {}
    targets = []
    seen_targets = set()
    all_rows = []
    seen_rows = set()

    for product in PRODUCTS:
        with _regular(proof_paths[product], 2 * 1024 * 1024) as stream:
            raw = stream.read(2 * 1024 * 1024 + 1)
        require(len(raw) <= 2 * 1024 * 1024, "evidence_limit_exceeded")
        qualifications[product] = hashlib.sha256(raw).hexdigest()
        proof = parse(raw)
        validate_proof(proof)
        require(proof["product"] == product, "qualification_product_mismatch")

        rows = read_document(row_paths[product])
        require(type(rows) is list and len(rows) > 0, "invalid_product_rows")
        product_targets = set()
        product_cells = set()
        for row in rows:
            require(type(row) is dict and row.get("product") == product, "foreign_product_row")
            tkey = target_key(row)
            product_targets.add(tkey)
            if tkey not in seen_targets:
                seen_targets.add(tkey)
                targets.append({
                    "product": row["product"],
                    "platform": row["platform"],
                    "python": row["python"],
                    "route": row["route"],
                })
            rkey = row_key(row)
            require(rkey not in seen_rows, "duplicate_cell")
            seen_rows.add(rkey)
            product_cells.add(rkey)
            all_rows.append(row)
        for tkey in product_targets:
            for scenario in OUTCOMES:
                require((*tkey, scenario) in product_cells, "cross_product_provenance_incomplete")
        require(
            proof["rows"] == sorted(digest(row) for row in rows),
            "qualification_rows_mismatch",
        )
        if product in builds and "sensei-core" in builds:
            require(
                proof["build"] == digest(builds[product])
                and proof["core_build"] == digest(builds["sensei-core"]),
                "qualification_build_mismatch",
            )
        if projection is not None:
            require(
                proof["projection"] == digest(projection),
                "qualification_projection_mismatch",
            )

    targets.sort(key=target_key)
    all_rows.sort(key=row_key)
    document = {
        "schema": SCHEMA,
        "builds": builds,
        "qualifications": qualifications,
        "targets": targets,
        "projection": projection,
        "rows": all_rows,
    }
    validate_input(document)
    return document


def render_operator_matrix(report, provenance, regressions):
    """Render a redacted Markdown operator matrix for W3-05."""
    lines = [
        "# Sensei Core Offline Integration Matrix (W3)",
        "",
        f"- **Decision:** `{report['decision']}`",
        f"- **Dispatch authority:** `{str(report['dispatch_authority']).lower()}`",
        f"- **Projection:** `{report['projection']['status']}` "
        f"(extractions=`{report['projection']['observation']['extractions'] if report['projection']['observation'] else 'none'}`)",
        f"- **Cross-product shared candidate provenance:** `{provenance['status']}`",
        f"- **Measured regressions across all cells:** `{len(regressions)}`",
        "",
        "## Verified Builds",
        "",
        "| Distribution | Version | Source Revision | Wheel SHA-256 | Status |",
        "| --- | --- | --- | --- | --- |",
    ]
    for name in DISTRIBUTIONS:
        entry = report["builds"][name]
        pin = entry.get("pin") or {}
        lines.append(
            f"| `{name}` | `{pin.get('version', '-')}` | `{pin.get('revision', '-')}` "
            f"| `{pin.get('sha256', '-')}` | `{entry['status']}` |"
        )
    lines.extend([
        "",
        "## Product Qualifications",
        "",
        "| Product | Issue | Status |",
        "| --- | --- | --- |",
    ])
    for name in PRODUCTS:
        q = report["qualifications"][name]
        lines.append(f"| `{name}` | `#{q['qualification']}` | `{q['status']}` |")
    lines.extend([
        "",
        "## Evaluated Targets",
        "",
        "| Product | Platform | Python | Route | Status | Observed | Verified Successes | Expected Holds | False Holds | No-ops | Repairs | Standalone Cost | Integrated Cost | Regressions |",
        "| --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for target in report["targets"]:
        s_sum = target["summary"]["standalone"]
        i_sum = target["summary"]["integrated"]
        t_regs = sum(len(c.get("regressions") or []) for c in target["cells"])
        s_cost = "unavailable" if s_sum["total_cost_units"] is None else str(s_sum["total_cost_units"])
        i_cost = "unavailable" if i_sum["total_cost_units"] is None else str(i_sum["total_cost_units"])
        lines.append(
            f"| `{target['product']}` | `{target['platform']}` | `{target['python']}` "
            f"| `{target['route']}` | `{target['status']}` | {i_sum['observed']}/{i_sum['assigned']} "
            f"| {i_sum['verified_successes']} | {i_sum['expected_holds_observed']} "
            f"| {i_sum['false_holds']} | {i_sum['no_ops']} | {i_sum['repairs'] if i_sum['repairs'] is not None else 'n/a'} "
            f"| {s_cost} | {i_cost} | {t_regs} |"
        )
    lines.extend([
        "",
        "## Residual Gaps and Unsupported Routes",
        "",
        "| Product | Platform | Route | Status | Reason |",
        "| --- | --- | --- | --- | --- |",
    ])
    for gap in report["gaps"]:
        plat = gap["platform"] if gap["platform"] is not None else "any"
        lines.append(
            f"| `{gap['product']}` | `{plat}` | `{gap['route']}` | `{gap['status']}` | `{gap['reason']}` |"
        )
    lines.extend([
        "",
        "## Rollback Procedure",
        "",
        "1. Disable explicit Sensei Core opt-in selection for **new** tasks.",
        "2. Retain the compatible reader, original immutable manifests, receipt bindings, pending operations, and unresolved reservations for already-admitted tasks.",
        "3. Prune only disposable derived caches.",
        "4. Re-verify the standalone control path without Core installed.",
        "",
        "## Reproducible Rerun Command",
        "",
        "```sh",
        report["rerun"],
        "```",
        "",
    ])
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--builds", type=Path, required=True)
    parser.add_argument("--projection", type=Path, required=True)
    parser.add_argument("--wheel", action="append", default=[], metavar="PRODUCT=PATH")
    parser.add_argument("--proof", action="append", default=[], metavar="PRODUCT=PATH")
    parser.add_argument("--rows", action="append", default=[], metavar="PRODUCT=PATH")
    parser.add_argument("--output-evidence", type=Path, required=True)
    parser.add_argument("--output-report", type=Path)
    parser.add_argument("--output-matrix", type=Path)
    args = parser.parse_args(argv)
    try:
        builds = read_document(args.builds)
        projection = read_document(args.projection)
        wheels = _parse_kv(args.wheel, DISTRIBUTIONS)
        proofs = _parse_kv(args.proof, PRODUCTS)
        row_paths = _parse_kv(args.rows, PRODUCTS)
        document = compose_document(
            builds=builds, projection=projection, proof_paths=proofs, row_paths=row_paths
        )
        provenance = verify_shared_provenance(document)
        report = evaluate(document, wheels=wheels, proofs=proofs)
        regressions = summarize_regressions(report)
    except EvidenceError as error:
        print(json.dumps({"status": "invalid", "reason": str(error)}), file=sys.stderr)
        return 2

    args.output_evidence.parent.mkdir(parents=True, exist_ok=True)
    args.output_evidence.write_bytes(canonical(document) + b"\n")
    enriched = {
        **report,
        "shared_provenance": provenance,
        "measured_regressions": regressions,
    }
    if args.output_report:
        args.output_report.parent.mkdir(parents=True, exist_ok=True)
        args.output_report.write_text(json.dumps(enriched, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.output_matrix:
        args.output_matrix.parent.mkdir(parents=True, exist_ok=True)
        args.output_matrix.write_text(render_operator_matrix(report, provenance, regressions), encoding="utf-8")
    print(json.dumps(enriched, sort_keys=True))
    if report["decision"] != "eligible_for_offline_opt_in" or regressions:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
