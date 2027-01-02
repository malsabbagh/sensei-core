"""Self-contained unit tests for E2E activation conformance (EN-05..EN-08)."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from evaluation.activation import (
    CASES,
    DISTRIBUTIONS,
    PRODUCTS,
    ActivationValidationError,
    build_synthetic_campaign,
    evaluate_campaign,
    finalize_manifest,
    parse_campaign_bytes,
    render_markdown_summary,
    run_negative_controls,
)
from evaluation.activation.contract import canonical_digest, sha256_file

REPO_ROOT = Path(__file__).resolve().parents[1]


class En05En08ActivationConformanceTests(unittest.TestCase):
    def test_synthetic_campaign_ready_and_all_13_negative_controls_reject(self) -> None:
        campaign = build_synthetic_campaign(include_code_linux=True, merged=True)
        manifest = evaluate_campaign(campaign)

        self.assertEqual(manifest["decision"], "ready_for_offline_pilot")
        self.assertEqual(manifest["exit_code"], 0)
        self.assertFalse(manifest["dispatch_authority"])
        self.assertFalse(manifest["live_provider_authority"])
        self.assertFalse(manifest["hosted_publication_authority"])
        self.assertEqual(manifest["violations"], [])
        self.assertEqual(manifest["en05"]["expected_cases"], 32)
        self.assertEqual(manifest["en05"]["present_cases"], 32)
        self.assertEqual(manifest["en05"]["verified_cases"], 32)
        self.assertEqual(manifest["en05"]["held_cases"], 0)

        controls = run_negative_controls(campaign)
        self.assertEqual(controls["total"], 14)
        self.assertEqual(controls["passed"], 14)
        self.assertTrue(controls["all_passed"])

    def test_pre_merge_and_code_linux_hold_returns_exit_3_without_violations(self) -> None:
        campaign = build_synthetic_campaign(include_code_linux=False, merged=False)
        manifest = evaluate_campaign(campaign)

        self.assertEqual(manifest["decision"], "held_offline_pilot_candidate")
        self.assertEqual(manifest["exit_code"], 3)
        self.assertEqual(manifest["violations"], [])
        self.assertEqual(len(manifest["en05"]["platform_holds"]), len(CASES))
        hold_codes = {h["code"] for h in manifest["holds"]}
        self.assertIn("pre_merge_enablement_candidate", hold_codes)
        self.assertIn("code_linux_host_leg_held", hold_codes)
        self.assertIn("independent_gate_held:qa_r6_probe_approval", hold_codes)
        self.assertIn("independent_gate_held:live_provider_inference", hold_codes)
        self.assertIn("independent_gate_held:hosted_publication", hold_codes)

    def test_en05_rejects_s0_with_core_present_and_missing_variants(self) -> None:
        campaign = build_synthetic_campaign()
        s0 = next(r for r in campaign["activation_cases"] if r["id"] == "code-sensei-S0")
        s0["build_ref"]["core_wheel_sha256"] = campaign["builds"]["sensei-core"]["wheel_sha256"]
        e1 = next(r for r in campaign["activation_cases"] if r["id"] == "qa-sensei-E1")
        e1["variants_verified"] = ["core_absent"]  # missing incompatible_same_version_build

        manifest = evaluate_campaign(campaign)
        self.assertEqual(manifest["decision"], "invalid")
        self.assertEqual(manifest["exit_code"], 2)
        codes = {v["code"] for v in manifest["violations"]}
        self.assertIn("s0_must_have_absent_core", codes)
        self.assertIn("missing_required_case_variants", codes)

    def test_en06_rejects_opaque_native_cli_or_qa_non_offline_retry_or_unseparated_review(self) -> None:
        campaign = build_synthetic_campaign()
        for row in campaign["boundaries"]["routes"]:
            if row["product"] == "qa-sensei" and row["workflow"] == "native-cli-opaque":
                row["support_state"] = "verified_loopback"
                row["session_bound"] = True
                row["final_verifier_bound"] = True
                row["screened_digest_matches_transmitted"] = True
            if row["product"] == "qa-sensei" and row["workflow"] == "retry-impact":
                row["support_state"] = "verified_loopback"
        # Collapse review decision workflow name so Review and Decision are no longer separated
        for row in campaign["boundaries"]["routes"]:
            if row["product"] == "review-sensei" and row["workflow"] == "decision-http":
                row["workflow"] = "review-extra"

        manifest = evaluate_campaign(campaign)
        self.assertEqual(manifest["decision"], "invalid")
        codes = {v["code"] for v in manifest["violations"]}
        self.assertIn("prohibited_transport_claimed_verified", codes)
        self.assertIn("qa_retry_must_remain_offline", codes)
        self.assertIn("review_and_decision_not_separated", codes)

    def test_en07_rejects_missing_reservation_zero_filled_spend_and_restart_delta(self) -> None:
        campaign = build_synthetic_campaign()
        campaign["accounting"]["code-sensei"]["reservation_preceded_send"] = False
        campaign["accounting"]["manager-sensei"]["spend"]["unknown_spend_zero_filled"] = True
        campaign["accounting"]["review-sensei"]["spend"]["review_decision_separated"] = False
        campaign["accounting"]["qa-sensei"]["before_after_counters"]["after_fresh_restart"]["tests"] += 1

        manifest = evaluate_campaign(campaign)
        self.assertEqual(manifest["decision"], "invalid")
        codes = {v["code"] for v in manifest["violations"]}
        self.assertIn("missing_prior_reservation", codes)
        self.assertIn("silent_zero_filled_unknown_spend", codes)
        self.assertIn("review_decision_accounting_not_separated", codes)
        self.assertIn("nonzero_fresh_restart_delta", codes)

    def test_en08_verifies_on_disk_wheel_hashes_and_rejects_tampered_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wheel_file = Path(tmp) / "sensei_core-0.1.0-py3-none-any.whl"
            wheel_file.write_bytes(b"synthetic-wheel-bytes-v1")
            good_sha = sha256_file(wheel_file)

            campaign = build_synthetic_campaign()
            campaign["builds"]["sensei-core"]["wheel_sha256"] = good_sha
            campaign["distribution"]["artifacts"]["sensei-core"]["wheel_sha256"] = good_sha
            for row in campaign["activation_cases"]:
                if row["case"] != "S0":
                    row["build_ref"]["core_wheel_sha256"] = good_sha

            ok_manifest = evaluate_campaign(campaign, wheel_paths={"sensei-core": wheel_file})
            self.assertEqual(ok_manifest["decision"], "ready_for_offline_pilot")
            self.assertTrue(ok_manifest["builds"]["sensei-core"]["wheel_file_verified"])

            wheel_file.write_bytes(b"tampered-wheel-bytes-v2")
            bad_manifest = evaluate_campaign(campaign, wheel_paths={"sensei-core": wheel_file})
            self.assertEqual(bad_manifest["decision"], "invalid")
            self.assertEqual(bad_manifest["exit_code"], 2)
            codes = {v["code"] for v in bad_manifest["violations"]}
            self.assertIn("wheel_bytes_mismatch", codes)

    def test_redaction_hygiene_and_strict_json_parser(self) -> None:
        with self.assertRaises(ActivationValidationError) as ctx:
            parse_campaign_bytes(b'{"a": 1, "a": 2}')
        self.assertEqual(str(ctx.exception), "duplicate_json_member")

        with self.assertRaises(ActivationValidationError) as ctx_f:
            parse_campaign_bytes(b'{"a": 1.5}')
        self.assertEqual(str(ctx_f.exception), "invalid_json_number")

        campaign = build_synthetic_campaign()
        campaign["candidate_notice"] = "Leaked /Users/example/private/path"
        manifest = evaluate_campaign(campaign)
        self.assertEqual(manifest["decision"], "invalid")
        self.assertTrue(any(v["code"].startswith("private_path_leak:") for v in manifest["violations"]))

    def test_markdown_summary_renders_all_sections_and_rerun_command(self) -> None:
        campaign = build_synthetic_campaign(include_code_linux=False, merged=False)
        manifest = evaluate_campaign(campaign, input_path="campaign-input.json")
        manifest["negative_controls"] = run_negative_controls(campaign)
        summary = render_markdown_summary(manifest)

        self.assertIn("EN-05 · 32-Case Activation Matrix", summary)
        self.assertIn("EN-06 · Final Protection & Route-by-Sink Boundaries", summary)
        self.assertIn("EN-07 · Reservations, Spend (`known` vs `unknown`)", summary)
        self.assertIn("EN-08 · Distribution, Upgrade, Trusted-Host Wiring & Independent Gates", summary)
        self.assertIn("Negative Controls (14/14 rejected cleanly)", summary)
        self.assertIn("python3.14 -B -m evaluation.activation --input campaign-input.json", summary)
        for dist in DISTRIBUTIONS:
            self.assertIn(dist, summary)
        for prod in PRODUCTS:
            self.assertIn(f"{prod}-S0", summary)
            self.assertIn(f"{prod}-R0", summary)

    def test_en05_checks_human_json_parity_on_held_and_unverified_rows(self) -> None:
        campaign = build_synthetic_campaign()
        target = next(r for r in campaign["activation_cases"] if r["id"] == "code-sensei-E1")
        target["status"] = "held"
        target["hold_reason"] = "awaiting_linux_runner"
        target["hold_owner"] = "CODE-HOST"
        target["next_action"] = "Run on Linux runner."
        target["cli_evidence"]["human_json_parity"] = False

        manifest = evaluate_campaign(campaign)
        self.assertEqual(manifest["decision"], "invalid")
        self.assertEqual(manifest["exit_code"], 2)
        codes = {v["code"] for v in manifest["violations"]}
        self.assertIn("human_json_parity_failed", codes)

    def test_en06_requires_verified_route_per_product_and_strict_transport_allowlist(self) -> None:
        # 1. All-held EN-06 campaign must NOT claim ready_for_offline_pilot
        held_campaign = build_synthetic_campaign()
        for row in held_campaign["boundaries"]["routes"]:
            row["support_state"] = "held"
        held_manifest = evaluate_campaign(held_campaign)
        self.assertEqual(held_manifest["decision"], "invalid")
        self.assertEqual(held_manifest["exit_code"], 2)
        held_codes = {v["code"] for v in held_manifest["violations"]}
        self.assertIn("product_missing_verified_boundary_route", held_codes)

        # 2. Unlisted/external transport (not containing 'live'/'native_cli') must still be rejected
        bad_transport_campaign = build_synthetic_campaign()
        for row in bad_transport_campaign["boundaries"]["routes"]:
            if row["product"] == "code-sensei" and row["workflow"] == "staged":
                row["transport"] = "https_external_vendor_endpoint"
        bad_manifest = evaluate_campaign(bad_transport_campaign)
        self.assertEqual(bad_manifest["decision"], "invalid")
        self.assertEqual(bad_manifest["exit_code"], 2)
        bad_codes = {v["code"] for v in bad_manifest["violations"]}
        self.assertIn("prohibited_transport_claimed_verified", bad_codes)

    def test_finalize_manifest_reconciles_decision_exit_code_and_digest(self) -> None:
        campaign = build_synthetic_campaign(include_code_linux=True, merged=True)
        manifest = evaluate_campaign(campaign)
        initial_digest = manifest["manifest_digest"]
        self.assertEqual(manifest["decision"], "ready_for_offline_pilot")
        self.assertEqual(manifest["exit_code"], 0)

        manifest["negative_controls"] = {"total": 13, "passed": 12, "all_passed": False, "results": []}
        manifest["violations"].append({"suite": "controls", "code": "negative_control_failed"})
        finalize_manifest(manifest)
        self.assertEqual(manifest["decision"], "invalid")
        self.assertEqual(manifest["exit_code"], 2)
        self.assertNotEqual(manifest["manifest_digest"], initial_digest)
        # Re-finalizing without changes is idempotent
        digest_after = manifest["manifest_digest"]
        finalize_manifest(manifest)
        self.assertEqual(manifest["manifest_digest"], digest_after)

    def test_cli_clean_directory_execution_and_no_stale_output_on_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env = dict(os.environ)
            env["PYTHONPATH"] = f"{REPO_ROOT / 'src'}{os.pathsep}{REPO_ROOT}"

            # 1. Clean-directory --fixture run -> exit 0
            out_manifest = tmp_path / "fixture-manifest.json"
            out_summary = tmp_path / "fixture-summary.md"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "evaluation.activation",
                    "--fixture",
                    "--run-controls",
                    "--out-manifest",
                    str(out_manifest),
                    "--out-summary",
                    str(out_summary),
                ],
                cwd=tmp_path,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(out_manifest.is_file())
            self.assertTrue(out_summary.is_file())
            data = json.loads(out_manifest.read_text(encoding="utf-8"))
            self.assertEqual(data["decision"], "ready_for_offline_pilot")
            self.assertTrue(data["negative_controls"]["all_passed"])

            # 2. Pre-merge held input -> exit 3 with manifest & summary written
            held_input = tmp_path / "held-input.json"
            held_campaign = build_synthetic_campaign(include_code_linux=False, merged=False)
            held_input.write_text(json.dumps(held_campaign), encoding="utf-8")
            held_manifest = tmp_path / "held-manifest.json"
            held_summary = tmp_path / "held-summary.md"
            proc_held = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "evaluation.activation",
                    "--input",
                    str(held_input),
                    "--run-controls",
                    "--out-manifest",
                    str(held_manifest),
                    "--out-summary",
                    str(held_summary),
                ],
                cwd=tmp_path,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_held.returncode, 3, proc_held.stderr)
            self.assertTrue(held_manifest.is_file())
            self.assertTrue(held_summary.is_file())

            # 3. Invalid input -> exit 2 and NO output files created
            bad_campaign = copy.deepcopy(held_campaign)
            bad_campaign["activation_cases"].pop()
            bad_input = tmp_path / "bad-input.json"
            bad_input.write_text(json.dumps(bad_campaign), encoding="utf-8")
            bad_manifest = tmp_path / "bad-manifest.json"
            bad_summary = tmp_path / "bad-summary.md"
            proc_bad = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "evaluation.activation",
                    "--input",
                    str(bad_input),
                    "--out-manifest",
                    str(bad_manifest),
                    "--out-summary",
                    str(bad_summary),
                ],
                cwd=tmp_path,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bad.returncode, 2)
            self.assertFalse(bad_manifest.exists())
            self.assertFalse(bad_summary.exists())
            # Also confirm deterministic canonical_digest stability
            self.assertEqual(len(canonical_digest(held_campaign)), 64)


if __name__ == "__main__":
    unittest.main()
