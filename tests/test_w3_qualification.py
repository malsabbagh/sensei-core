"""Adverse, provenance, unified verdict (G6), and reproducible matrix (G7) tests."""

import contextlib
import copy
import hashlib
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from evaluation.integration.__main__ import main as cli_main
from evaluation.integration.compose import (
    compose_document,
    main as compose_main,
    render_operator_matrix,
    summarize_regressions,
    verify_shared_provenance,
)
from evaluation.integration.contract import (
    DISTRIBUTIONS,
    PLATFORMS,
    PRODUCTS,
    PROOF_SCHEMA,
    QUALIFICATION,
    EvidenceError,
    canonical,
    digest,
)
from evaluation.integration.fixture import FixtureOwner, run_fixture
from evaluation.integration.matrix import evaluate
from evaluation.integration.scenario import SCENARIO_SCHEMA, materialize_shared_scenario

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _file_sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _resign_product(rows, proof_path, rows_out_path, proof_out_path):
    rows_out_path.write_bytes(canonical(rows) + b"\n")
    proof_obj = json.loads(Path(proof_path).read_text(encoding="utf-8"))
    proof_obj["rows"] = sorted(digest(row) for row in rows)
    proof_out_path.write_bytes(canonical(proof_obj) + b"\n")
    return rows_out_path, proof_out_path


class SharedScenarioAndComposeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="sensei-w3-qual-test-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()

    def _build_full_installed_fixture(self, *, package_dir=None):
        pkg = Path(package_dir) if package_dir is not None else self.base
        wheels_dir = pkg / "wheels"
        proofs_dir = pkg / "proofs"
        rows_dir = pkg / "rows"
        wheels_dir.mkdir(parents=True, exist_ok=True)
        proofs_dir.mkdir(parents=True, exist_ok=True)
        rows_dir.mkdir(parents=True, exist_ok=True)

        doc = copy.deepcopy(run_fixture())
        code_target = next(t for t in doc["targets"] if t["product"] == "code-sensei")
        other_platform = next(p for p in PLATFORMS if p != code_target["platform"])
        doc["targets"].append(code_target | {"platform": other_platform})
        doc["rows"].extend(
            row | {"platform": other_platform}
            for row in list(doc["rows"])
            if row["product"] == "code-sensei"
        )
        for row in doc["rows"]:
            row["evidence"] = "installed_offline"
        doc["projection"]["evidence"] = "installed_offline"

        wheels = {}
        builds = {}
        for dist in DISTRIBUTIONS:
            member = f"{dist.replace('-', '_')}-1.0.0"
            whl = wheels_dir / f"{member}-py3-none-any.whl"
            with zipfile.ZipFile(whl, "w") as archive:
                archive.writestr(
                    f"{member}.dist-info/METADATA",
                    f"Metadata-Version: 2.1\nName: {dist}\nVersion: 1.0.0\n",
                )
            wheels[dist] = whl
            builds[dist] = {"revision": "a" * 40, "version": "1.0.0", "sha256": _file_sha(whl)}

        proofs = {}
        row_files = {}
        for product in PRODUCTS:
            prows = [row for row in doc["rows"] if row["product"] == product]
            row_path = rows_dir / f"{product}-rows.json"
            row_path.write_bytes(canonical(prows) + b"\n")
            row_files[product] = row_path
            proof_data = {
                "schema": PROOF_SCHEMA,
                "product": product,
                "qualification": QUALIFICATION[product],
                "build": digest(builds[product]),
                "core_build": digest(builds["sensei-core"]),
                "projection": digest(doc["projection"]),
                "evidence": "installed_offline",
                "checks": {
                    "outside_checkout": True,
                    "standalone_without_core": True,
                    "explicit_opt_in": True,
                },
                "rows": sorted(digest(row) for row in prows),
                "unsupported_routes": ["api", "native_cli"],
            }
            proof_path = proofs_dir / f"{product}-proof.json"
            # Include trailing newline to verify original proof bytes are hashed verbatim.
            proof_path.write_bytes(canonical(proof_data) + b"\n")
            proofs[product] = proof_path

        return builds, doc["projection"], wheels, proofs, row_files

    def _run_compose_and_cli(
        self, *, work_dir, builds, projection, wheels, proofs, row_files
    ):
        work_dir.mkdir(parents=True, exist_ok=True)
        builds_path = work_dir / "builds.json"
        proj_path = work_dir / "projection.json"
        builds_path.write_bytes(canonical(builds) + b"\n")
        proj_path.write_bytes(canonical(projection) + b"\n")
        evidence_out = work_dir / "evidence.json"
        report_out = work_dir / "report.json"
        matrix_out = work_dir / "matrix.md"

        argv = [
            "--builds", str(builds_path),
            "--projection", str(proj_path),
            "--output-evidence", str(evidence_out),
            "--output-report", str(report_out),
            "--output-matrix", str(matrix_out),
        ]
        for dist, path in wheels.items():
            argv.extend(["--wheel", f"{dist}={path}"])
        for product, path in proofs.items():
            argv.extend(["--proof", f"{product}={path}"])
        for product, path in row_files.items():
            argv.extend(["--rows", f"{product}={path}"])

        compose_stdout, compose_stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(compose_stdout), contextlib.redirect_stderr(compose_stderr):
            compose_code = compose_main(argv)

        cli_code = None
        cli_report = None
        if evidence_out.is_file():
            cli_argv = ["--evidence", str(evidence_out)]
            for dist, path in wheels.items():
                cli_argv.extend(["--wheel", f"{dist}={path}"])
            for product, path in proofs.items():
                cli_argv.extend(["--proof", f"{product}={path}"])
            cli_stdout, cli_stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(cli_stdout), contextlib.redirect_stderr(cli_stderr):
                cli_code = cli_main(cli_argv)
            if cli_stdout.getvalue().strip():
                cli_report = json.loads(cli_stdout.getvalue())

        return {
            "compose_code": compose_code,
            "compose_stdout": compose_stdout.getvalue(),
            "compose_stderr": compose_stderr.getvalue(),
            "compose_report": json.loads(report_out.read_text(encoding="utf-8"))
            if report_out.is_file()
            else None,
            "matrix_md": matrix_out.read_text(encoding="utf-8") if matrix_out.is_file() else None,
            "evidence_out": evidence_out,
            "report_out": report_out,
            "matrix_out": matrix_out,
            "cli_code": cli_code,
            "cli_report": cli_report,
        }

    def test_shared_scenario_is_deterministic_across_fresh_directories(self):
        one, p1 = materialize_shared_scenario(self.base / "run1")
        two, p2 = materialize_shared_scenario(self.base / "run2")
        self.assertEqual(one["schema"], SCENARIO_SCHEMA)
        self.assertEqual(p1.read_bytes(), p2.read_bytes())
        self.assertEqual(len(one["scenarios"]), 8)
        amp = one["scenarios"]["amplified"]
        self.assertEqual(amp["baseline_counts"], [3, 3, 3])
        self.assertEqual(amp["candidate_counts"], [3, 1, 3])
        self.assertNotEqual(amp["baseline_pins"], amp["candidate_pins"])
        for role in ("gateway", "service", "client"):
            whl = self.base / "run1" / "scenarios" / "amplified" / amp["runtime_wheels"][role]["wheel_rel"]
            self.assertTrue(whl.is_file())
            self.assertEqual(_file_sha(whl), amp["runtime_wheels"][role]["wheel_sha256"])

    def test_unified_evaluate_and_provenance_reject_mismatched_cross_product_candidate(self):
        builds, projection, wheels, proofs, row_files = self._build_full_installed_fixture()
        document = compose_document(
            builds=builds, projection=projection, proof_paths=proofs, row_paths=row_files
        )
        provenance = verify_shared_provenance(document)
        self.assertEqual(provenance["status"], "shared_provenance_verified")
        report = evaluate(document, wheels=wheels, proofs=proofs)
        self.assertEqual(report["decision"], "eligible_for_offline_opt_in")
        self.assertFalse(report["dispatch_authority"])
        self.assertEqual(report["measured_regressions"], [])
        self.assertEqual(summarize_regressions(report), [])
        matrix_md = render_operator_matrix(report)
        self.assertIn("eligible_for_offline_opt_in", matrix_md)
        self.assertIn("shared_provenance_verified", matrix_md)

        # Swapping candidate digest for one product MUST hold inside unified evaluate() itself.
        swapped = copy.deepcopy(document)
        qa_amp = next(
            row for row in swapped["rows"]
            if row["product"] == "qa-sensei" and row["scenario"] == "amplified"
        )
        qa_amp["inputs"]["candidate"] = "f" * 64
        for mode in ("standalone", "integrated"):
            qa_amp[mode]["input_digest"] = digest(qa_amp["inputs"])
        qa_rows = [row for row in swapped["rows"] if row["product"] == "qa-sensei"]
        qa_proof_obj = json.loads(proofs["qa-sensei"].read_text(encoding="utf-8"))
        qa_proof_obj["rows"] = sorted(digest(row) for row in qa_rows)
        swapped_proof = self.base / "qa-swapped-proof.json"
        swapped_proof.write_bytes(canonical(qa_proof_obj) + b"\n")
        swapped["qualifications"]["qa-sensei"] = _file_sha(swapped_proof)

        unified = evaluate(swapped, wheels=wheels, proofs=proofs | {"qa-sensei": swapped_proof})
        self.assertEqual(unified["decision"], "hold")
        self.assertFalse(unified["dispatch_authority"])
        self.assertEqual(unified["shared_provenance"]["status"], "cross_product_candidate_mismatch")
        self.assertIn("shared_provenance:cross_product_candidate_mismatch", unified["hold_reasons"])
        with self.assertRaisesRegex(EvidenceError, "^cross_product_candidate_mismatch$"):
            verify_shared_provenance(swapped)

    def test_table_driven_isolated_hold_failures_agree_across_compose_cli_and_markdown(self):
        """Each failure is injected in isolation on an otherwise eligible installed run."""
        cases = (
            "mixed_gain_wall_ms_regression",
            "first_pass_regressed_true_to_false",
            "repairs_increased_0_to_2",
            "missing_required_measurement_usage_units",
            "unpaired_optional_measurement_wall_ms",
            "zero_gain_all_metrics_equal",
            "single_platform_code_proof_missing_linux",
            "single_platform_code_proof_missing_macos",
            "mixed_candidate_cross_product",
            "mixed_policy_cross_product",
        )

        for case in cases:
            with self.subTest(case=case):
                case_dir = self.base / f"isolated-{case}"
                builds, projection, wheels, proofs, row_files = self._build_full_installed_fixture(
                    package_dir=case_dir
                )
                mut_dir = case_dir / "mutated"
                mut_dir.mkdir(parents=True, exist_ok=True)
                target_product = "manager-sensei"

                if case == "mixed_gain_wall_ms_regression":
                    rows = json.loads(row_files[target_product].read_text(encoding="utf-8"))
                    rows[0]["standalone"]["parse_count"] = 4
                    rows[0]["integrated"]["parse_count"] = 1
                    rows[0]["standalone"]["wall_ms"] = 10
                    rows[0]["integrated"]["wall_ms"] = 50
                    row_files[target_product], proofs[target_product] = _resign_product(
                        rows, proofs[target_product],
                        mut_dir / "rows.json", mut_dir / "proof.json",
                    )
                elif case == "first_pass_regressed_true_to_false":
                    rows = json.loads(row_files[target_product].read_text(encoding="utf-8"))
                    rows[0]["standalone"]["first_attempt_success"] = True
                    rows[0]["integrated"]["first_attempt_success"] = False
                    row_files[target_product], proofs[target_product] = _resign_product(
                        rows, proofs[target_product],
                        mut_dir / "rows.json", mut_dir / "proof.json",
                    )
                elif case == "repairs_increased_0_to_2":
                    rows = json.loads(row_files[target_product].read_text(encoding="utf-8"))
                    rows[0]["standalone"]["repair_count"] = 0
                    rows[0]["integrated"]["repair_count"] = 2
                    row_files[target_product], proofs[target_product] = _resign_product(
                        rows, proofs[target_product],
                        mut_dir / "rows.json", mut_dir / "proof.json",
                    )
                elif case == "missing_required_measurement_usage_units":
                    rows = json.loads(row_files[target_product].read_text(encoding="utf-8"))
                    rows[0]["standalone"]["usage_units"] = None
                    rows[0]["integrated"]["usage_units"] = None
                    row_files[target_product], proofs[target_product] = _resign_product(
                        rows, proofs[target_product],
                        mut_dir / "rows.json", mut_dir / "proof.json",
                    )
                elif case == "unpaired_optional_measurement_wall_ms":
                    rows = json.loads(row_files[target_product].read_text(encoding="utf-8"))
                    rows[0]["standalone"]["wall_ms"] = 10
                    rows[0]["integrated"]["wall_ms"] = None
                    row_files[target_product], proofs[target_product] = _resign_product(
                        rows, proofs[target_product],
                        mut_dir / "rows.json", mut_dir / "proof.json",
                    )
                elif case == "zero_gain_all_metrics_equal":
                    rows = json.loads(row_files[target_product].read_text(encoding="utf-8"))
                    for row in rows:
                        for metric in (
                            "parse_count", "work_units", "wire_bytes", "source_bytes",
                            "usage_units", "index_units",
                        ):
                            row["integrated"][metric] = row["standalone"][metric]
                    row_files[target_product], proofs[target_product] = _resign_product(
                        rows, proofs[target_product],
                        mut_dir / "rows.json", mut_dir / "proof.json",
                    )
                elif case in (
                    "single_platform_code_proof_missing_linux",
                    "single_platform_code_proof_missing_macos",
                ):
                    target_product = "code-sensei"
                    drop = "linux" if case.endswith("linux") else "macos"
                    rows = [
                        r for r in json.loads(row_files["code-sensei"].read_text(encoding="utf-8"))
                        if r["platform"] != drop
                    ]
                    row_files["code-sensei"], proofs["code-sensei"] = _resign_product(
                        rows, proofs["code-sensei"],
                        mut_dir / "rows.json", mut_dir / "proof.json",
                    )
                elif case == "mixed_candidate_cross_product":
                    target_product = "qa-sensei"
                    rows = json.loads(row_files["qa-sensei"].read_text(encoding="utf-8"))
                    rows[0]["inputs"]["candidate"] = "e" * 64
                    for mode in ("standalone", "integrated"):
                        rows[0][mode]["input_digest"] = digest(rows[0]["inputs"])
                    row_files["qa-sensei"], proofs["qa-sensei"] = _resign_product(
                        rows, proofs["qa-sensei"],
                        mut_dir / "rows.json", mut_dir / "proof.json",
                    )
                elif case == "mixed_policy_cross_product":
                    target_product = "qa-sensei"
                    rows = json.loads(row_files["qa-sensei"].read_text(encoding="utf-8"))
                    rows[0]["inputs"]["policy"] = "c" * 64
                    for mode in ("standalone", "integrated"):
                        rows[0][mode]["input_digest"] = digest(rows[0]["inputs"])
                    row_files["qa-sensei"], proofs["qa-sensei"] = _resign_product(
                        rows, proofs["qa-sensei"],
                        mut_dir / "rows.json", mut_dir / "proof.json",
                    )

                out = self._run_compose_and_cli(
                    work_dir=case_dir,
                    builds=builds,
                    projection=projection,
                    wheels=wheels,
                    proofs=proofs,
                    row_files=row_files,
                )
                self.assertEqual(out["compose_code"], 3)
                self.assertEqual(out["cli_code"], 3)
                self.assertEqual(out["compose_report"], out["cli_report"])
                report = out["compose_report"]
                self.assertEqual(report["decision"], "hold")
                self.assertFalse(report["dispatch_authority"])
                self.assertTrue(report["hold_reasons"])

                # Operator Markdown MUST state hold and NEVER claim eligibility.
                md = out["matrix_md"]
                self.assertIn("- **Decision:** `hold`", md)
                self.assertNotIn("eligible_for_offline_opt_in", md)

                # Case-specific assertions confirming the exact gate fired.
                t = next(x for x in report["targets"] if x["product"] == target_product)
                if case == "mixed_gain_wall_ms_regression":
                    self.assertEqual(t["status"], "hold")
                    self.assertEqual(len(report["measured_regressions"]), 1)
                    self.assertEqual(report["measured_regressions"][0]["regressions"], ["wall_ms"])
                    self.assertIn("measured_regression_wall_ms", md)
                elif case == "first_pass_regressed_true_to_false":
                    self.assertEqual(t["status"], "hold")
                    self.assertIn("first_attempt_success_regressed", t["hold_reasons"])
                elif case == "repairs_increased_0_to_2":
                    self.assertEqual(t["status"], "hold")
                    self.assertIn("repairs_increased", t["hold_reasons"])
                elif case == "missing_required_measurement_usage_units":
                    self.assertEqual(t["status"], "hold")
                    self.assertIn("missing_measurement_usage_units", t["hold_reasons"])
                elif case == "unpaired_optional_measurement_wall_ms":
                    self.assertEqual(t["status"], "hold")
                    self.assertIn("unpaired_measurement_wall_ms", t["hold_reasons"])
                elif case == "zero_gain_all_metrics_equal":
                    self.assertEqual(t["status"], "hold")
                    self.assertIn("no_measured_gain", t["hold_reasons"])
                elif case.startswith("single_platform_code_proof_"):
                    drop = "linux" if case.endswith("linux") else "macos"
                    self.assertTrue(
                        any(
                            g["product"] == "code-sensei"
                            and g["platform"] == drop
                            and g["route"] == "offline"
                            and g["status"] == "unverified"
                            for g in report["gaps"]
                        )
                    )
                elif case == "mixed_candidate_cross_product":
                    self.assertEqual(
                        report["shared_provenance"]["status"],
                        "cross_product_candidate_mismatch",
                    )
                    self.assertEqual(t["status"], "hold")
                elif case == "mixed_policy_cross_product":
                    self.assertEqual(
                        report["shared_provenance"]["status"],
                        "cross_product_policy_mismatch",
                    )
                    self.assertIn("shared_provenance:cross_product_policy_mismatch", report["hold_reasons"])
                    self.assertEqual(t["status"], "hold")
                    with self.assertRaisesRegex(EvidenceError, "^cross_product_policy_mismatch$"):
                        verify_shared_provenance(
                            json.loads(out["evidence_out"].read_text(encoding="utf-8"))
                        )

    def test_positive_control_and_executable_relative_rerun_from_fresh_directory(self):
        pkg = self.base / "eligible-pkg"
        builds, projection, wheels, proofs, row_files = self._build_full_installed_fixture(
            package_dir=pkg
        )
        out = self._run_compose_and_cli(
            work_dir=pkg,
            builds=builds,
            projection=projection,
            wheels=wheels,
            proofs=proofs,
            row_files=row_files,
        )
        self.assertEqual(out["compose_code"], 0)
        self.assertEqual(out["cli_code"], 0)
        report = out["compose_report"]
        self.assertEqual(report["decision"], "eligible_for_offline_opt_in")
        self.assertFalse(report["dispatch_authority"])
        self.assertEqual(report["measured_regressions"], [])
        self.assertEqual(report["hold_reasons"], [])
        self.assertTrue(all(t["status"] == "verified_with_gain" for t in report["targets"]))

        # Composer and direct CLI agree on EVERY field.
        for key in (
            "decision",
            "dispatch_authority",
            "targets",
            "qualifications",
            "projection",
            "builds",
            "gaps",
            "shared_provenance",
            "measured_regressions",
            "hold_reasons",
            "rerun",
        ):
            self.assertEqual(report[key], out["cli_report"][key], key)

        # Verify operator Markdown contains all G7 required details and zero host paths.
        md = out["matrix_md"]
        self.assertNotIn(str(self.base), md)
        self.assertNotIn(str(self.base), report["rerun"])
        self.assertIn("- **Decision:** `eligible_for_offline_opt_in`", md)
        self.assertIn(projection["snapshot_digest"], md)
        for p_digest in report["shared_provenance"]["policy_digests"]:
            self.assertIn(p_digest, md)
        for product in PRODUCTS:
            self.assertIn(report["qualifications"][product]["proof_sha256"], md)
        for dist in DISTRIBUTIONS:
            self.assertIn(builds[dist]["sha256"], md)
        self.assertIn("First-Pass", md)
        self.assertIn("Findings", md)
        self.assertIn("Tests", md)
        self.assertIn("Cost / Verified Success", md)
        self.assertIn("unavailable", md)
        self.assertIn("Rollback Procedure", md)
        self.assertIn(report["rerun"], md)

        # Copy ONLY the evidence package (evidence.json, wheels/, proofs/) into a fresh directory,
        # delete the original package, and execute the EXACT printed rerun command!
        fresh = self.base / "fresh-rerun-dir"
        fresh.mkdir()
        shutil.copy2(pkg / "evidence.json", fresh / "evidence.json")
        shutil.copytree(pkg / "wheels", fresh / "wheels")
        shutil.copytree(pkg / "proofs", fresh / "proofs")
        shutil.rmtree(pkg)

        cmd = shlex.split(report["rerun"])
        # Use the active interpreter binary if python3 on PATH differs in version/env.
        self.assertEqual(cmd[0], "python3")
        env = {
            **os.environ,
            "PYTHONPATH": os.pathsep.join([str(_REPO_ROOT), str(_REPO_ROOT / "src")]),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        rerun_proc = subprocess.run(
            [sys.executable, *cmd[1:]],
            cwd=fresh,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(rerun_proc.returncode, 0, rerun_proc.stderr)
        rerun_report = json.loads(rerun_proc.stdout)
        self.assertEqual(rerun_report, report)

        # Also verify the printed rerun command reproduces exit 3 and identical JSON on a hold!
        hold_pkg = self.base / "hold-pkg"
        h_builds, h_proj, h_wheels, h_proofs, h_rows = self._build_full_installed_fixture(
            package_dir=hold_pkg
        )
        m_rows = json.loads(h_rows["manager-sensei"].read_text(encoding="utf-8"))
        m_rows[0]["standalone"]["wall_ms"] = 10
        m_rows[0]["integrated"]["wall_ms"] = 50
        _resign_product(m_rows, h_proofs["manager-sensei"], h_rows["manager-sensei"], h_proofs["manager-sensei"])
        hold_out = self._run_compose_and_cli(
            work_dir=hold_pkg,
            builds=h_builds,
            projection=h_proj,
            wheels=h_wheels,
            proofs=h_proofs,
            row_files=h_rows,
        )
        self.assertEqual(hold_out["compose_code"], 3)
        fresh_hold = self.base / "fresh-hold-rerun"
        fresh_hold.mkdir()
        shutil.copy2(hold_pkg / "evidence.json", fresh_hold / "evidence.json")
        shutil.copytree(hold_pkg / "wheels", fresh_hold / "wheels")
        shutil.copytree(hold_pkg / "proofs", fresh_hold / "proofs")
        hold_cmd = shlex.split(hold_out["compose_report"]["rerun"])
        hold_proc = subprocess.run(
            [sys.executable, *hold_cmd[1:]],
            cwd=fresh_hold,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(hold_proc.returncode, 3, hold_proc.stderr)
        self.assertEqual(json.loads(hold_proc.stdout), hold_out["compose_report"])

    def test_invalid_inputs_exit_2_and_never_leave_stale_eligible_outputs(self):
        pkg = self.base / "stale-cleanup-pkg"
        builds, projection, wheels, proofs, row_files = self._build_full_installed_fixture(
            package_dir=pkg
        )
        # First produce an eligible output set.
        first = self._run_compose_and_cli(
            work_dir=pkg,
            builds=builds,
            projection=projection,
            wheels=wheels,
            proofs=proofs,
            row_files=row_files,
        )
        self.assertEqual(first["compose_code"], 0)
        self.assertTrue(first["evidence_out"].is_file())
        self.assertTrue(first["report_out"].is_file())
        self.assertTrue(first["matrix_out"].is_file())

        # Tampered proof byte after compose fails evaluate() & CLI with exit 3 (hold).
        doc = json.loads(first["evidence_out"].read_text(encoding="utf-8"))
        tampered_proof = self.base / "tampered-proof.json"
        tampered_proof.write_bytes(proofs["code-sensei"].read_bytes() + b" ")
        res_tamper = evaluate(doc, wheels=wheels, proofs=proofs | {"code-sensei": tampered_proof})
        self.assertEqual(res_tamper["qualifications"]["code-sensei"]["status"], "qualification_digest_mismatch")
        self.assertEqual(res_tamper["decision"], "hold")
        tamper_cli_argv = ["--evidence", str(first["evidence_out"])]
        for dist, path in wheels.items():
            tamper_cli_argv.extend(["--wheel", f"{dist}={path}"])
        for product, path in (proofs | {"code-sensei": tampered_proof}).items():
            tamper_cli_argv.extend(["--proof", f"{product}={path}"])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main(tamper_cli_argv), 3)

        # Now run compose with a stale projection (exit 2) targeting the SAME output paths:
        # stale eligible files MUST be unlinked!
        stale_proj = projection | {"snapshot_digest": "9" * 64}
        stale_out = self._run_compose_and_cli(
            work_dir=pkg,
            builds=builds,
            projection=stale_proj,
            wheels=wheels,
            proofs=proofs,
            row_files=row_files,
        )
        self.assertEqual(stale_out["compose_code"], 2)
        self.assertEqual(
            json.loads(stale_out["compose_stderr"]),
            {"status": "invalid", "reason": "qualification_projection_mismatch"},
        )
        self.assertFalse(first["evidence_out"].exists())
        self.assertFalse(first["report_out"].exists())
        self.assertFalse(first["matrix_out"].exists())

        # Re-establish eligible outputs, then run with missing required proof (exit 2):
        # stale eligible files MUST again be unlinked!
        again = self._run_compose_and_cli(
            work_dir=pkg,
            builds=builds,
            projection=projection,
            wheels=wheels,
            proofs=proofs,
            row_files=row_files,
        )
        self.assertEqual(again["compose_code"], 0)
        missing_proofs = {k: v for k, v in proofs.items() if k != "qa-sensei"}
        miss_out = self._run_compose_and_cli(
            work_dir=pkg,
            builds=builds,
            projection=projection,
            wheels=wheels,
            proofs=missing_proofs,
            row_files=row_files,
        )
        self.assertEqual(miss_out["compose_code"], 2)
        self.assertEqual(
            json.loads(miss_out["compose_stderr"]),
            {"status": "invalid", "reason": "qualification_evidence_missing"},
        )
        self.assertFalse(again["evidence_out"].exists())
        self.assertFalse(again["report_out"].exists())
        self.assertFalse(again["matrix_out"].exists())

        # Omitted scenario from one product -> exit 2.
        omitted_rows = json.loads(row_files["review-sensei"].read_text(encoding="utf-8"))[:-1]
        omitted_path = self.base / "review-omitted-rows.json"
        omitted_path.write_bytes(canonical(omitted_rows) + b"\n")
        omitted_out = self._run_compose_and_cli(
            work_dir=pkg,
            builds=builds,
            projection=projection,
            wheels=wheels,
            proofs=proofs,
            row_files=row_files | {"review-sensei": omitted_path},
        )
        self.assertEqual(omitted_out["compose_code"], 2)
        self.assertEqual(
            json.loads(omitted_out["compose_stderr"]),
            {"status": "invalid", "reason": "cross_product_provenance_incomplete"},
        )

        # Un-resigned rows -> exit 2.
        mut_rows = json.loads(row_files["qa-sensei"].read_text(encoding="utf-8"))
        mut_rows[0]["inputs"]["candidate"] = "d" * 64
        for mode in ("standalone", "integrated"):
            mut_rows[0][mode]["input_digest"] = digest(mut_rows[0]["inputs"])
        mut_path = self.base / "qa-unresigned-rows.json"
        mut_path.write_bytes(canonical(mut_rows) + b"\n")
        unresigned_out = self._run_compose_and_cli(
            work_dir=pkg,
            builds=builds,
            projection=projection,
            wheels=wheels,
            proofs=proofs,
            row_files=row_files | {"qa-sensei": mut_path},
        )
        self.assertEqual(unresigned_out["compose_code"], 2)
        self.assertEqual(
            json.loads(unresigned_out["compose_stderr"]),
            {"status": "invalid", "reason": "qualification_rows_mismatch"},
        )

        # Missing product rows fail closed.
        missing_rows = {k: v for k, v in row_files.items() if k != "qa-sensei"}
        with self.assertRaisesRegex(EvidenceError, "^product_rows_missing$"):
            compose_document(
                builds=builds, projection=projection, proof_paths=proofs, row_paths=missing_rows
            )

        # materialize_shared_scenario refuses non-empty output directory.
        non_empty = self.base / "occupied"
        non_empty.mkdir()
        (non_empty / "stale.txt").write_text("old", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "^output_directory_not_empty$"):
            materialize_shared_scenario(non_empty)

    def test_fixture_cli_conformance_semantics_remain_separate(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_main(["--fixture"])
        self.assertEqual(code, 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report["decision"], "fixture_only")
        self.assertFalse(report["dispatch_authority"])

        # Inject a fixture regression -> exit 1 and decision == "hold".
        read_layers = FixtureOwner._read_layers

        def narrower_view(owner, source, permitted, expected, facts):
            if owner.root.name == "integrated" and "gateway.py" not in source:
                source = {path: file for path, file in source.items() if path != "service.py"}
            return read_layers(owner, source, permitted, expected, facts)

        reg_out = io.StringIO()
        with patch.object(FixtureOwner, "_read_layers", narrower_view), contextlib.redirect_stdout(reg_out):
            reg_code = cli_main(["--fixture"])
        self.assertEqual(reg_code, 1)
        reg_report = json.loads(reg_out.getvalue())
        self.assertEqual(reg_report["decision"], "hold")
        self.assertFalse(reg_report["dispatch_authority"])


if __name__ == "__main__":
    unittest.main()
