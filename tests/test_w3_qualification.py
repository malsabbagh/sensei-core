"""Adverse and provenance tests for the shared W3 scenario and coordinator composition."""

import copy
import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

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
from evaluation.integration.fixture import run_fixture
from evaluation.integration.matrix import evaluate
from evaluation.integration.scenario import SCENARIO_SCHEMA, materialize_shared_scenario


def _file_sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class SharedScenarioAndComposeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="sensei-w3-qual-test-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()

    def _build_full_installed_fixture(self):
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
            whl = self.base / f"{member}-py3-none-any.whl"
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
            row_path = self.base / f"{product}-rows.json"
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
            proof_path = self.base / f"{product}-proof.json"
            # Include trailing newline to verify original proof bytes are hashed verbatim.
            proof_path.write_bytes(canonical(proof_data) + b"\n")
            proofs[product] = proof_path

        return builds, doc["projection"], wheels, proofs, row_files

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

    def test_compose_verifies_full_matrix_and_rejects_mismatched_cross_product_candidate(self):
        builds, projection, wheels, proofs, row_files = self._build_full_installed_fixture()
        document = compose_document(
            builds=builds, projection=projection, proof_paths=proofs, row_paths=row_files
        )
        provenance = verify_shared_provenance(document)
        self.assertEqual(provenance["status"], "shared_provenance_verified")
        report = evaluate(document, wheels=wheels, proofs=proofs)
        self.assertEqual(report["decision"], "eligible_for_offline_opt_in")
        self.assertEqual(summarize_regressions(report), [])
        matrix_md = render_operator_matrix(report, provenance, [])
        self.assertIn("eligible_for_offline_opt_in", matrix_md)
        self.assertIn("shared_provenance_verified", matrix_md)

        # Deliberately swap candidate digest for one product only:
        # structural evaluate() permits independent inputs, but coordinator provenance MUST reject.
        swapped = copy.deepcopy(document)
        qa_amp = next(
            row for row in swapped["rows"]
            if row["product"] == "qa-sensei" and row["scenario"] == "amplified"
        )
        qa_amp["inputs"]["candidate"] = "f" * 64
        for mode in ("standalone", "integrated"):
            qa_amp[mode]["input_digest"] = digest(qa_amp["inputs"])
        # Re-sign QA proof for swapped row so structural evaluate() stays green.
        qa_rows = [row for row in swapped["rows"] if row["product"] == "qa-sensei"]
        qa_proof_obj = json.loads(proofs["qa-sensei"].read_text(encoding="utf-8"))
        qa_proof_obj["rows"] = sorted(digest(row) for row in qa_rows)
        swapped_proof = self.base / "qa-swapped-proof.json"
        swapped_proof.write_bytes(canonical(qa_proof_obj) + b"\n")
        swapped["qualifications"]["qa-sensei"] = _file_sha(swapped_proof)
        structural = evaluate(swapped, wheels=wheels, proofs=proofs | {"qa-sensei": swapped_proof})
        self.assertEqual(structural["decision"], "eligible_for_offline_opt_in")
        with self.assertRaisesRegex(EvidenceError, "^cross_product_candidate_mismatch$"):
            verify_shared_provenance(swapped)

    def test_adverse_cases_changed_proof_stale_projection_regression_and_replay(self):
        builds, projection, wheels, proofs, row_files = self._build_full_installed_fixture()
        builds_path = self.base / "builds.json"
        proj_path = self.base / "projection.json"
        builds_path.write_bytes(canonical(builds) + b"\n")
        proj_path.write_bytes(canonical(projection) + b"\n")

        evidence_out = self.base / "evidence.json"
        report_out = self.base / "report.json"
        matrix_out = self.base / "matrix.md"
        argv = [
            "--builds", str(builds_path),
            "--projection", str(proj_path),
            "--output-evidence", str(evidence_out),
            "--output-report", str(report_out),
            "--output-matrix", str(matrix_out),
        ]
        for dist, path in wheels.items():
            argv.extend(["--wheel", f"{dist}={path}"])
        for product in PRODUCTS:
            argv.extend(["--proof", f"{product}={proofs[product]}"])
            argv.extend(["--rows", f"{product}={row_files[product]}"])

        self.assertEqual(compose_main(argv), 0)
        saved_report = json.loads(report_out.read_text(encoding="utf-8"))
        self.assertEqual(saved_report["decision"], "eligible_for_offline_opt_in")
        self.assertTrue(matrix_out.is_file())

        # Adverse 1: changed proof byte after compose (whitespace tamper) fails evaluate().
        doc = json.loads(evidence_out.read_text(encoding="utf-8"))
        tampered_proof = self.base / "tampered-proof.json"
        tampered_proof.write_bytes(proofs["code-sensei"].read_bytes() + b" ")
        res_tamper = evaluate(doc, wheels=wheels, proofs=proofs | {"code-sensei": tampered_proof})
        self.assertEqual(res_tamper["qualifications"]["code-sensei"]["status"], "qualification_digest_mismatch")
        self.assertEqual(res_tamper["decision"], "hold")

        # Adverse 2: stale projection fails proof binding at compose time (exit 2).
        stale_proj = projection | {"snapshot_digest": "9" * 64}
        stale_proj_path = self.base / "stale-projection.json"
        stale_proj_path.write_bytes(canonical(stale_proj) + b"\n")
        stale_argv = [stale_proj_path if str(x) == str(proj_path) else x for x in argv]
        self.assertEqual(compose_main([str(x) for x in stale_argv]), 2)

        # Adverse 3: measured regression holds compose_main even when another metric improved.
        reg_rows = json.loads(row_files["manager-sensei"].read_text(encoding="utf-8"))
        reg_rows[0]["standalone"]["wall_ms"] = 10
        reg_rows[0]["integrated"]["wall_ms"] = 50
        reg_rows_path = self.base / "mgr-reg-rows.json"
        reg_rows_path.write_bytes(canonical(reg_rows) + b"\n")
        reg_proof_obj = json.loads(proofs["manager-sensei"].read_text(encoding="utf-8"))
        reg_proof_obj["rows"] = sorted(digest(row) for row in reg_rows)
        reg_proof_path = self.base / "mgr-reg-proof.json"
        reg_proof_path.write_bytes(canonical(reg_proof_obj) + b"\n")
        reg_argv = [
            f"manager-sensei={reg_rows_path}" if x == f"manager-sensei={row_files['manager-sensei']}"
            else f"manager-sensei={reg_proof_path}" if x == f"manager-sensei={proofs['manager-sensei']}"
            else x
            for x in argv
        ]
        self.assertEqual(compose_main(reg_argv), 3)
        reg_report = json.loads(report_out.read_text(encoding="utf-8"))
        self.assertEqual(len(reg_report["measured_regressions"]), 1)
        self.assertEqual(reg_report["measured_regressions"][0]["regressions"], ["wall_ms"])

        # Adverse 4: end-to-end compose_main rejects diverging per-product candidate digests (exit 2),
        # even when QA re-signs its own proof for the swapped candidate!
        import contextlib
        import io

        mismatch_rows = json.loads(row_files["qa-sensei"].read_text(encoding="utf-8"))
        mismatch_rows[0]["inputs"]["candidate"] = "e" * 64
        for mode in ("standalone", "integrated"):
            mismatch_rows[0][mode]["input_digest"] = digest(mismatch_rows[0]["inputs"])
        mismatch_rows_path = self.base / "qa-mismatch-rows.json"
        mismatch_rows_path.write_bytes(canonical(mismatch_rows) + b"\n")
        mismatch_proof_obj = json.loads(proofs["qa-sensei"].read_text(encoding="utf-8"))
        mismatch_proof_obj["rows"] = sorted(digest(row) for row in mismatch_rows)
        mismatch_proof_path = self.base / "qa-mismatch-proof.json"
        mismatch_proof_path.write_bytes(canonical(mismatch_proof_obj) + b"\n")
        mismatch_argv = [
            f"qa-sensei={mismatch_rows_path}" if x == f"qa-sensei={row_files['qa-sensei']}"
            else f"qa-sensei={mismatch_proof_path}" if x == f"qa-sensei={proofs['qa-sensei']}"
            else x
            for x in argv
        ]
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            self.assertEqual(compose_main(mismatch_argv), 2)
        self.assertEqual(
            json.loads(stderr_buf.getvalue()),
            {"status": "invalid", "reason": "cross_product_candidate_mismatch"},
        )

        # Adverse 4b: un-resigned proof paired with mutated rows fails at compose_document.
        unresigned_argv = [
            f"qa-sensei={mismatch_rows_path}" if x == f"qa-sensei={row_files['qa-sensei']}" else x
            for x in argv
        ]
        stderr_buf_unresigned = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf_unresigned):
            self.assertEqual(compose_main(unresigned_argv), 2)
        self.assertEqual(
            json.loads(stderr_buf_unresigned.getvalue()),
            {"status": "invalid", "reason": "qualification_rows_mismatch"},
        )

        # Adverse 5: end-to-end compose_main rejects omitted scenario from one product (exit 2).
        omitted_rows = json.loads(row_files["review-sensei"].read_text(encoding="utf-8"))[:-1]
        omitted_rows_path = self.base / "review-omitted-rows.json"
        omitted_rows_path.write_bytes(canonical(omitted_rows) + b"\n")
        omitted_argv = [
            f"review-sensei={omitted_rows_path}" if x == f"review-sensei={row_files['review-sensei']}" else x
            for x in argv
        ]
        stderr_buf2 = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf2):
            self.assertEqual(compose_main(omitted_argv), 2)
        self.assertEqual(
            json.loads(stderr_buf2.getvalue()),
            {"status": "invalid", "reason": "cross_product_provenance_incomplete"},
        )

        # Adverse 6: missing product proof or missing product rows fail closed.
        missing_proofs = {k: v for k, v in proofs.items() if k != "qa-sensei"}
        with self.assertRaisesRegex(EvidenceError, "^qualification_evidence_missing$"):
            compose_document(
                builds=builds, projection=projection, proof_paths=missing_proofs, row_paths=row_files
            )
        missing_rows = {k: v for k, v in row_files.items() if k != "qa-sensei"}
        with self.assertRaisesRegex(EvidenceError, "^product_rows_missing$"):
            compose_document(
                builds=builds, projection=projection, proof_paths=proofs, row_paths=missing_rows
            )

        # Adverse 7: materialize_shared_scenario refuses non-empty output directory.
        non_empty = self.base / "occupied"
        non_empty.mkdir()
        (non_empty / "stale.txt").write_text("old", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "^output_directory_not_empty$"):
            materialize_shared_scenario(non_empty)


if __name__ == "__main__":
    unittest.main()
