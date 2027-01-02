"""Compose product-owned W3 evidence with unified qualification and operator reporting."""

import argparse
import hashlib
import json
import os
import sys
import tempfile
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
from .matrix import (
    _regular,
    evaluate,
    evaluate_shared_provenance,
    read_document,
    summarize_regressions,
)


def _parse_kv(items, allowed):
    result = {}
    for item in items:
        name, sep, value = item.partition("=")
        require(sep and name in allowed and value and name not in result, "invalid_local_input")
        result[name] = Path(value).resolve()
    return result


def verify_shared_provenance(document, *, required_products=PRODUCTS):
    """Verify cross-product source and candidate identity agreement, raising on mismatch."""
    validate_input(document)
    provenance = evaluate_shared_provenance(document, required_products=required_products)
    require(provenance["status"] == "shared_provenance_verified", provenance["status"])
    return provenance


def _atomic_write_bytes(path, data):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def _unlink_outputs(*paths):
    for path in paths:
        if path is None:
            continue
        try:
            Path(path).unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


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


def _format_ratio(ratio):
    if ratio is None:
        return "unavailable"
    return f"{ratio['numerator']}/{ratio['denominator']}"


def render_operator_matrix(report, provenance=None, regressions=None):
    """Render a redacted Markdown operator matrix from the unified evaluation report."""
    provenance = report["shared_provenance"] if provenance is None else provenance
    regressions = report["measured_regressions"] if regressions is None else regressions
    obs = report["projection"].get("observation")
    snapshot_digest = obs["snapshot_digest"] if obs else "none"
    extractions = obs["extractions"] if obs else "none"
    policy_digests = provenance.get("policy_digests") or []
    policy_summary = ", ".join(f"`{p}`" for p in policy_digests) if policy_digests else "`none`"
    hold_reasons = report.get("hold_reasons") or []
    hold_summary = ", ".join(f"`{r}`" for r in hold_reasons) if hold_reasons else "`none`"

    lines = [
        "# Sensei Core Offline Integration Matrix (W3)",
        "",
        f"- **Decision:** `{report['decision']}`",
        f"- **Dispatch authority:** `{str(report['dispatch_authority']).lower()}`",
        f"- **Hold reasons:** {hold_summary}",
        f"- **Projection:** `{report['projection']['status']}` (extractions=`{extractions}`)",
        f"- **Snapshot / Graph digest:** `{snapshot_digest}`",
        f"- **Policy digests:** {policy_summary}",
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
        "| Product | Issue | Proof SHA-256 | Unsupported Routes | Status |",
        "| --- | --- | --- | --- | --- |",
    ])
    for name in PRODUCTS:
        q = report["qualifications"][name]
        proof_sha = q.get("proof_sha256") or "missing"
        unsupported = ", ".join(q.get("unsupported_routes") or ()) or "none"
        lines.append(
            f"| `{name}` | `#{q['qualification']}` | `{proof_sha}` | `{unsupported}` | `{q['status']}` |"
        )
    lines.extend([
        "",
        "## Shared Provenance Digests",
        "",
        "| Scenario | Products | Repositories Digest | Candidate Digest | Policy Digests | Rows |",
        "| --- | --- | --- | --- | --- | ---: |",
    ])
    scenarios = provenance.get("scenarios") or {}
    for scenario in OUTCOMES:
        entry = scenarios.get(scenario)
        if entry is None:
            lines.append(f"| `{scenario}` | `missing` | `-` | `-` | `-` | 0 |")
            continue
        prods = ", ".join(entry.get("products") or ())
        pols = ", ".join(entry.get("policy_digests") or ()) or "-"
        lines.append(
            f"| `{scenario}` | `{prods}` | `{entry['repositories_digest']}` "
            f"| `{entry['candidate']}` | `{pols}` | {entry['row_count']} |"
        )
    lines.extend([
        "",
        "## Evaluated Targets",
        "",
        "| Product | Platform | Python | Route | Status | Hold / Regression Reasons | Observed | Verified Successes | Expected Holds | False Holds | No-ops | First-Pass | Repairs | Findings | Tests | Standalone Cost | Integrated Cost | Cost / Verified Success | Regressions |",
        "| --- | --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for target in report["targets"]:
        s_sum = target["summary"]["standalone"]
        i_sum = target["summary"]["integrated"]
        t_regs = sum(len(c.get("regressions") or []) for c in target["cells"])
        reasons_text = ", ".join(target.get("hold_reasons") or ()) or "none"
        first_pass = (
            "unavailable"
            if i_sum["first_attempt_successes"] is None
            else str(i_sum["first_attempt_successes"])
        )
        repairs = "unavailable" if i_sum["repairs"] is None else str(i_sum["repairs"])
        findings = f"{s_sum.get('findings', 0)}/{i_sum.get('findings', 0)}"
        tests = f"{s_sum.get('tests', 0)}/{i_sum.get('tests', 0)}"
        s_cost = "unavailable" if s_sum["total_cost_units"] is None else str(s_sum["total_cost_units"])
        i_cost = "unavailable" if i_sum["total_cost_units"] is None else str(i_sum["total_cost_units"])
        cost_ratio = _format_ratio(i_sum["cost_per_verified_success_units"])
        lines.append(
            f"| `{target['product']}` | `{target['platform']}` | `{target['python']}` "
            f"| `{target['route']}` | `{target['status']}` | `{reasons_text}` "
            f"| {i_sum['observed']}/{i_sum['assigned']} "
            f"| {i_sum['verified_successes']} | {i_sum['expected_holds_observed']} "
            f"| {i_sum['false_holds']} | {i_sum['no_ops']} | {first_pass} | {repairs} "
            f"| {findings} | {tests} | {s_cost} | {i_cost} | {cost_ratio} | {t_regs} |"
        )
    held_details = []
    for target in report["targets"]:
        for cell in target["cells"]:
            if cell["status"] == "hold" or cell.get("regressions"):
                held_details.append((target, cell))
    if held_details or regressions:
        lines.extend([
            "",
            "## Hold and Regression Details",
            "",
            "| Product | Platform | Python | Route | Scenario | Cell Status | Reasons | Regressions |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ])
        for target, cell in held_details:
            cell_reasons = ", ".join(cell.get("reasons") or ()) or "none"
            cell_regs = ", ".join(cell.get("regressions") or ()) or "none"
            lines.append(
                f"| `{target['product']}` | `{target['platform']}` | `{target['python']}` "
                f"| `{target['route']}` | `{cell['scenario']}` | `{cell['status']}` "
                f"| `{cell_reasons}` | `{cell_regs}` |"
            )
    lines.extend([
        "",
        "## Residual Gaps and Declared Unsupported Routes",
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
        report = evaluate(
            document,
            wheels=wheels,
            proofs=proofs,
            evidence_path=args.output_evidence,
        )
    except EvidenceError as error:
        _unlink_outputs(args.output_evidence, args.output_report, args.output_matrix)
        print(json.dumps({"status": "invalid", "reason": str(error)}), file=sys.stderr)
        return 2

    try:
        _atomic_write_bytes(args.output_evidence, canonical(document) + b"\n")
        if args.output_report:
            _atomic_write_bytes(
                args.output_report,
                (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            )
        if args.output_matrix:
            _atomic_write_bytes(
                args.output_matrix,
                render_operator_matrix(report).encode("utf-8"),
            )
    except OSError:
        _unlink_outputs(args.output_evidence, args.output_report, args.output_matrix)
        print(json.dumps({"status": "invalid", "reason": "output_write_failed"}), file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0 if report["decision"] == "eligible_for_offline_opt_in" else 3


if __name__ == "__main__":
    raise SystemExit(main())
