"""Human-readable Markdown summary renderer for EN-05..EN-08 activation manifests."""

from __future__ import annotations

from typing import Any

from .contract import DISTRIBUTIONS, EFFECT_COUNTERS, PRODUCTS


def render_markdown_summary(manifest: dict[str, Any]) -> str:
    """Render a deterministic, redacted Markdown summary from an evaluated manifest."""
    lines: list[str] = []
    lines.append(f"# E2E Activation Conformance Summary (`{manifest['campaign_id']}`)")
    lines.append("")
    lines.append(f"- **Decision:** `{manifest['decision']}` (exit `{manifest['exit_code']}`)")
    lines.append(f"- **Host / Python:** `{manifest['host_platform']}` / `{manifest['python_version']}`")
    lines.append(f"- **Input SHA-256:** `{manifest['input_digest']}`")
    lines.append(f"- **Manifest SHA-256:** `{manifest['manifest_digest']}`")
    lines.append(
        f"- **Authority flags:** `dispatch_authority={manifest['dispatch_authority']}`, "
        f"`live_provider_authority={manifest['live_provider_authority']}`, "
        f"`hosted_publication_authority={manifest['hosted_publication_authority']}`"
    )
    lines.append(f"- **Candidate status:** {manifest['candidate_notice']}")
    lines.append("")
    lines.append("## Clean-Directory Rerun Command")
    lines.append("")
    lines.append("```sh")
    lines.append(manifest["rerun_command"])
    lines.append("```")
    lines.append("")

    # Build Inventory
    lines.append("## 5-Distribution Build & Wheel Inventory")
    lines.append("")
    lines.append("| Distribution | Version | Revision | Wheel SHA-256 | Candidate State | Platforms Tested |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    builds = manifest["builds"]
    for dist in DISTRIBUTIONS:
        b = builds.get(dist, {})
        rev = str(b.get("revision", ""))[:12]
        whl = str(b.get("wheel_sha256", ""))
        plats = ", ".join(b.get("platforms_tested", []))
        lines.append(
            f"| `{dist}` | `{b.get('version', '')}` | `{rev}` | `{whl}` | `{b.get('candidate_status', '')}` | {plats} |"
        )
    lines.append("")

    # EN-05 32-Case Matrix
    en05 = manifest["en05"]
    lines.append(
        f"## EN-05 · 32-Case Activation Matrix ({en05['verified_cases']}/{en05['expected_cases']} verified, "
        f"{en05['held_cases']} held)"
    )
    lines.append("")
    lines.append("| Product | Verified | Held | Unverified | Failed | Total |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
    for prod in PRODUCTS:
        counts = en05["per_product"][prod]
        lines.append(
            f"| `{prod}` | {counts['verified']} | {counts['held']} | {counts['unverified']} | "
            f"{counts['failed']} | {counts['total']} |"
        )
    lines.append("")
    lines.append(
        "| Case ID | Mode | Status | Platforms Observed | Platforms Held | CLI/Host Parity | Core Imported (CLI/Host) | Effects | Reason |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for row in en05["cases"]:
        cli_ev = row["cli_evidence"]
        host_ev = row["host_evidence"]
        biz = row["business_effect_observation"]
        parity = "yes" if (cli_ev["verified"] and host_ev["verified"]) else "no"
        imp = f"{cli_ev['core_imported']}/{host_ev['core_imported']}"
        eff = "none" if not biz["effects_occurred"] else "observed"
        obs_p = ", ".join(row["platforms_observed"]) or "-"
        held_p = ", ".join(row["platforms_held"]) or "-"
        lines.append(
            f"| `{row['id']}` | `{row['mode']}` | `{row['status']}` | {obs_p} | {held_p} | "
            f"{parity} | `{imp}` | {eff} | `{cli_ev['reason_code']}` |"
        )
    lines.append("")

    # EN-06 Boundary Matrix
    en06 = manifest["en06"]
    lines.append(
        f"## EN-06 · Final Protection & Route-by-Sink Boundaries ({en06['verified_routes']} verified, "
        f"{en06['held_or_unsupported_routes']} held/unsupported)"
    )
    lines.append("")
    lines.append(
        "| Product | Workflow | Transport | Tool Visibility | Output Sink | Support State | Req Refusal Sends | Resp Refusal Unsafe Writes | Positive Control |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | ---: | ---: | --- |")
    for r in en06["routes"]:
        lines.append(
            f"| `{r['product']}` | `{r['workflow']}` | `{r['transport']}` | `{r['tool_visibility']}` | "
            f"`{r['output_sink']}` | `{r['support_state']}` | {r['request_refusal_sends']} | "
            f"{r['response_refusal_unsafe_writes']} | `{r['positive_control_verified']}` |"
        )
    lines.append("")
    lines.append(
        "Mutation controls passed per product: "
        + ", ".join(
            f"`{p}` {en06['mutation_controls_passed'].get(p, 0)}/{en06['expected_mutations_per_product']}"
            for p in PRODUCTS
        )
    )
    lines.append("")

    # EN-07 Accounting & Rollback
    en07 = manifest["en07"]
    lines.append("## EN-07 · Reservations, Spend (`known` vs `unknown`), Replay Zero-Delta & Rollback")
    lines.append("")
    lines.append(
        "| Product | Task / Operation | Known Measured | Estimated | Unknown Spend Preserved | Replay Deltas | Restart Deltas | Reconciliation Steps |"
    )
    lines.append("| --- | --- | ---: | ---: | ---: | --- | --- | ---: |")
    for prod in PRODUCTS:
        item = en07["per_product"].get(prod, {})
        r_d = ", ".join(f"{c}={item.get('replay_deltas', {}).get(c, '?')}" for c in EFFECT_COUNTERS)
        f_d = ", ".join(f"{c}={item.get('restart_deltas', {}).get(c, '?')}" for c in EFFECT_COUNTERS)
        lines.append(
            f"| `{prod}` | `{item.get('original_task_id')}` / `{item.get('operation_id')}` | "
            f"`{item.get('known_measured_units')}` | `{item.get('estimated_units')}` | "
            f"{item.get('unknown_spend_count')} | `{r_d}` | `{f_d}` | {item.get('reconciliation_steps_count')} |"
        )
    lines.append("")

    # EN-08 Distribution & Gates
    en08 = manifest["en08"]
    lines.append("## EN-08 · Distribution, Upgrade, Trusted-Host Wiring & Independent Gates")
    lines.append("")
    lines.append(
        "Install/upgrade/rollback checks passed per product: "
        + ", ".join(
            f"`{p}` {en08['install_checks_passed'].get(p, 0)}/{en08['expected_install_checks_per_product']}"
            for p in PRODUCTS
        )
    )
    lines.append("")
    lines.append("| Independent Gate | Status | Owner | Next Action |")
    lines.append("| --- | --- | --- | --- |")
    for gate_name, gate in en08["independent_gates"].items():
        lines.append(
            f"| `{gate_name}` | `{gate['status']}` | {gate['owner']} | {gate['next_action']} |"
        )
    lines.append("")

    # Negative Controls (if attached)
    controls = manifest.get("negative_controls")
    if isinstance(controls, dict):
        lines.append(
            f"## Negative Controls ({controls['passed']}/{controls['total']} rejected cleanly)"
        )
        lines.append("")
        lines.append("| Control | Expected | Observed Decision | Violation Codes |")
        lines.append("| --- | --- | --- | --- |")
        for item in controls["results"]:
            codes = ", ".join(f"`{c}`" for c in item["observed_codes"])
            lines.append(
                f"| `{item['name']}` | `invalid` | `{item['observed_decision']}` | {codes} |"
            )
        lines.append("")

    # Violations & Holds
    if manifest["violations"]:
        lines.append("## Blocking Violations")
        lines.append("")
        for v in manifest["violations"]:
            lines.append(f"- `{v.get('suite')}` / `{v.get('code')}`: `{v}`")
        lines.append("")

    if manifest["holds"]:
        lines.append("## Explicit Holds & Limitations")
        lines.append("")
        for h in manifest["holds"]:
            detail = h.get("detail") or h.get("next_action") or h.get("reason") or ""
            lines.append(f"- `{h.get('suite')}` / `{h.get('code')}`: {detail}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
