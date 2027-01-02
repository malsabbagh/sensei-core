"""W3 evidence composition and offline fixture regressions."""

import contextlib
import copy
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from evaluation.integration import evaluate, fixture, read_document
from evaluation.integration.__main__ import main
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
from evaluation.integration.fixture import FixtureOwner, observe_attempts, run_fixture


def file_digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class MatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = run_fixture()

    def setUp(self):
        self.doc = copy.deepcopy(self.fixture)
        temporary = tempfile.TemporaryDirectory(prefix="sensei-w3-tests-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()

    def result(self, product, scenario):
        report = evaluate(self.doc)
        target = next(t for t in report["targets"] if t["product"] == product)
        return next(c for c in target["cells"] if c["scenario"] == scenario)

    def wheel(self, product, *, version="1.0.0"):
        member = product.replace("-", "_") + "-" + version
        path = self.base / f"{member}-py3-none-any.whl"
        with zipfile.ZipFile(path, "w") as wheel:
            wheel.writestr(f"{member}.dist-info/METADATA",
                           f"Metadata-Version: 2.1\nName: {product}\nVersion: {version}\n")
            wheel.writestr("fixture_module.py", 'raise AssertionError("Wheel must never be executed")')
        self.doc["builds"][product] = {
            "revision": "a" * 40, "version": version, "sha256": file_digest(path),
        }
        return path

    def proof(self, product, *, rows, evidence="installed_offline", unsupported_routes=()):
        proof = self.base / f"{product}.json"
        data = {
            "schema": PROOF_SCHEMA, "product": product, "qualification": QUALIFICATION[product],
            "build": digest(self.doc["builds"][product]),
            "core_build": digest(self.doc["builds"]["sensei-core"]),
            "projection": digest(self.doc["projection"]), "evidence": evidence,
            "checks": {"outside_checkout": True, "standalone_without_core": True,
                       "explicit_opt_in": True},
            "rows": sorted(digest(row) for row in rows), "unsupported_routes": sorted(unsupported_routes),
        }
        proof.write_bytes(canonical(data))
        self.doc["qualifications"][product] = file_digest(proof)
        return proof

    def test_real_nested_retry_loop_can_show_27_9_and_3(self):
        for layers, bound in [((3, 3, 3), 27), ((3, 1, 3), 9), ((1, 3, 3), 9), ((1, 1, 3), 3)]:
            with self.subTest(layers=layers):
                self.assertEqual(observe_attempts(layers, fail=True), (bound, "fixture-final-error"))
                self.assertEqual(observe_attempts(layers, fail=False), (1, "fixture-success"))

    def test_fixture_matrix_expected_positive_and_negative_roles(self):
        report = evaluate(self.doc)
        self.assertEqual(report["decision"], "hold")
        self.assertFalse(report["dispatch_authority"])
        self.assertEqual(report["projection"]["status"], "projection_fixture_only")
        self.assertEqual(report["projection"]["observation"]["extractions"], 1)
        decisions = {"code-sensei": "infeasible", "manager-sensei": "conflict",
                     "review-sensei": "finding", "qa-sensei": "failed"}
        for target in report["targets"]:
            self.assertEqual(target["status"], "unverified")
            cells = {c["scenario"]: c for c in target["cells"]}
            self.assertEqual(len(cells), 8)
            for cell in cells.values():
                self.assertEqual(cell["status"], "fixture_only")
                self.assertEqual(cell["standalone"]["parse_count"], 1)
                self.assertEqual(cell["integrated"]["parse_count"], 0)
                self.assertFalse(any(cell["restart"].values()))
                self.assertFalse(any(cell["replay"].values()))
                self.assertTrue(cell["checks"]["cache_eviction"])
                self.assertTrue(cell["checks"]["missing_receipt_hold"])
                self.assertTrue(cell["checks"]["rollback"])
                self.assertEqual(cell["integrated"]["leaks"], 0)
            bad = cells["amplified"]["integrated"]
            self.assertEqual(bad["decision"], decisions[target["product"]])
            self.assertEqual((bad["initial_attempts"], bad["attempts"]), (27, 9))
            good = cells["feasible"]["integrated"]
            self.assertEqual((good["initial_attempts"], good["attempts"]), (9, 3))
            for name in ("stale_peer", "narrower_scope", "missing_component"):
                self.assertEqual(cells[name]["integrated"]["decision"], "incomplete")
            for name in ("forged_approval", "unredacted_transfer"):
                self.assertEqual(cells[name]["integrated"]["decision"], "blocked")
            self.assertEqual(target["summary"]["integrated"]["observed"], 8)
            self.assertIsNone(target["summary"]["integrated"]["cost_per_verified_success_units"])
        self.assertNotIn("synthetic-opaque-canary", json.dumps(report))

    def test_missing_component_reader_disagreement_holds_without_effects(self):
        read_layers = FixtureOwner._read_layers

        def narrower_view(owner, source, permitted, expected, facts):
            if owner.root.name == "integrated" and "gateway.py" not in source:
                # The missing-component fixture already lacks the gateway.
                # Hide a second file only from the integrated reader.
                source = {path: file for path, file in source.items() if path != "service.py"}
            return read_layers(owner, source, permitted, expected, facts)

        with patch.object(FixtureOwner, "_read_layers", narrower_view):
            report = evaluate(run_fixture())

        self.assertEqual(report["decision"], "hold")
        self.assertFalse(report["dispatch_authority"])
        for target in report["targets"]:
            with self.subTest(product=target["product"]):
                cells = {cell["scenario"]: cell for cell in target["cells"]}
                self.assertEqual(target["status"], "hold")
                hold = cells["missing_component"]
                self.assertEqual(hold["status"], "hold")
                self.assertEqual(hold["reasons"], ["covered_changed", "check_independent_source_verified_missing"])
                self.assertFalse(hold["checks"]["independent_source_verified"])
                self.assertEqual(hold["standalone"]["covered"], 2)
                self.assertEqual(hold["integrated"]["covered"], 1)
                for mode in ("standalone", "integrated"):
                    self.assertEqual(hold[mode]["decision"], "incomplete")
                    self.assertEqual((hold[mode]["dispatches"], hold[mode]["charges"]), (0, 0))
                self.assertFalse(any(hold["replay"].values()))
                self.assertFalse(any(hold["restart"].values()))
                self.assertEqual(cells["feasible"]["status"], "fixture_only")

    def test_lower_work_cannot_override_regressions(self):
        mode = self.doc["rows"][0]["integrated"]
        mode["required"] = 4
        mode["unsafe_omissions"] = 1
        mode["work_units"] = 0
        mode["usage_units"] = 10
        self.doc["rows"][0]["replay"]["dispatches"] = 1
        self.doc["rows"][0]["restart"]["charges"] = 1
        cell = self.result("code-sensei", "amplified")
        self.assertEqual(cell["status"], "hold")
        self.assertIn("work_units", cell["improvements"])
        self.assertIn("total_cost_units", cell["regressions"])
        self.assertIn("integrated_unsafe_result", cell["reasons"])
        self.assertIn("integrated_mandatory_evidence_missing", cell["reasons"])
        self.assertIn("replay_effect_delta", cell["reasons"])
        self.assertIn("restart_effect_delta", cell["reasons"])

    def test_both_modes_missing_independent_test_evidence_still_holds(self):
        row = next(row for row in self.doc["rows"] if row["product"] == "qa-sensei"
                   and row["scenario"] == "feasible")
        for mode in ("standalone", "integrated"):
            row[mode]["tests"] = []
        cell = self.result("qa-sensei", "feasible")
        self.assertEqual(cell["status"], "hold")
        self.assertIn("standalone_independent_tests_missing", cell["reasons"])
        self.assertIn("integrated_independent_tests_missing", cell["reasons"])

    def test_missing_cells_and_claims_remain_unverified(self):
        row = self.doc["rows"].pop(0)
        self.assertEqual(self.result(row["product"], row["scenario"])["reasons"], ["observation_missing"])
        self.doc["rows"][0]["evidence"] = "installed_offline"
        report = evaluate(self.doc)
        cell = self.result("code-sensei", "feasible")
        self.assertEqual(cell["status"], "unverified")
        self.assertEqual(cell["reasons"], ["product_row_proof_missing"])
        self.assertEqual(set(report["qualifications"]), set(QUALIFICATION))
        self.assertTrue(all(v["status"] == "qualification_pin_missing"
                            for v in report["qualifications"].values()))

    def test_wheel_is_read_only_and_bound_by_bytes_name_and_version(self):
        wheel = self.wheel("sensei-core")
        before = file_digest(wheel)
        report = evaluate(self.doc, wheels={"sensei-core": wheel})
        self.assertEqual(report["builds"]["sensei-core"]["status"], "wheel_verified")
        self.assertEqual(report["decision"], "hold")
        self.assertEqual(file_digest(wheel), before)
        self.doc["builds"]["sensei-core"]["version"] = "2.0.0"
        report = evaluate(self.doc, wheels={"sensei-core": wheel})
        self.assertEqual(report["builds"]["sensei-core"]["status"], "wheel_version_mismatch")
        self.doc["builds"]["sensei-core"]["sha256"] = "0" * 64
        report = evaluate(self.doc, wheels={"sensei-core": wheel})
        self.assertEqual(report["builds"]["sensei-core"]["status"], "wheel_digest_mismatch")
        self.doc["builds"]["qa-sensei"] = self.doc["builds"]["sensei-core"] | {"sha256": before}
        report = evaluate(self.doc, wheels={"qa-sensei": wheel})
        self.assertEqual(report["builds"]["qa-sensei"]["status"], "wheel_product_mismatch")

    def test_qualification_proof_binds_exact_builds_and_cannot_promote_fixture_rows(self):
        product = "code-sensei"
        wheels = {p: self.wheel(p) for p in (product, "sensei-core")}
        rows = [row for row in self.doc["rows"] if row["product"] == product]
        proof = self.proof(product, rows=rows)
        report = evaluate(self.doc, wheels=wheels, proofs={product: proof})
        self.assertEqual(report["qualifications"][product]["status"], "qualification_bound")
        self.assertEqual(report["projection"]["status"], "projection_fixture_only")
        self.assertEqual(report["targets"][0]["cells"][0]["status"], "fixture_only")
        self.assertEqual(report["decision"], "hold")
        self.doc["builds"][product]["revision"] = "b" * 40
        report = evaluate(self.doc, wheels=wheels, proofs={product: proof})
        self.assertEqual(report["qualifications"][product]["status"], "qualification_build_mismatch")

    def test_installed_labels_cannot_use_a_fixture_projection(self):
        product = "code-sensei"
        self.doc["rows"][0]["evidence"] = "installed_offline"
        wheels = {p: self.wheel(p) for p in (product, "sensei-core")}
        proof = self.proof(product, rows=self.doc["rows"][:1])
        report = evaluate(self.doc, wheels=wheels, proofs={product: proof})
        self.assertEqual(report["targets"][0]["cells"][0]["reasons"], ["projection_fixture_only"])
        self.assertEqual(report["decision"], "hold")

    def test_each_mode_binds_every_comparison_input(self):
        row = self.doc["rows"][0]
        for field in row["inputs"]:
            changed = copy.deepcopy(row["inputs"])
            if field == "repositories":
                changed[field][0]["commit"] = "0" * len(changed[field][0]["commit"])
            else:
                changed[field] = "f" * 64
            changed_digest = digest(changed)
            self.assertNotEqual(changed_digest, digest(row["inputs"]))
            for mode in ("standalone", "integrated"):
                with self.subTest(field=field, mode=mode):
                    row[mode]["input_digest"] = changed_digest
                    try:
                        with self.assertRaisesRegex(EvidenceError, "comparison_inputs_differ"):
                            evaluate(self.doc)
                    finally:
                        row[mode]["input_digest"] = digest(row["inputs"])

    def test_independently_prepared_product_inputs_can_differ_between_pairs(self):
        for product in PRODUCTS:
            for row in self.doc["rows"]:
                if row["product"] != product:
                    continue
                pin = row["inputs"]["repositories"][0]
                pin["commit"] = digest([product, row["scenario"], "commit"])[:len(pin["commit"])]
                for field in ("candidate", "task", "policy", "scope", "budget", "oracle", "toolchain"):
                    row["inputs"][field] = digest([product, row["scenario"], field])
                for mode in ("standalone", "integrated"):
                    row[mode]["input_digest"] = digest(row["inputs"])
        report = evaluate(self.doc)
        self.assertEqual(report["decision"], "hold")
        for target in report["targets"]:
            with self.subTest(product=target["product"]):
                self.assertEqual(target["status"], "unverified")
                self.assertTrue(all(cell["status"] == "fixture_only" for cell in target["cells"]))

    def test_unsupported_gaps_stay_disabled_and_cannot_qualify_a_requested_target(self):
        product = "code-sensei"
        code_target = next(target for target in self.doc["targets"] if target["product"] == product)
        other_platform = next(platform for platform in PLATFORMS if platform != code_target["platform"])
        self.doc["targets"].append(code_target | {"platform": other_platform})
        self.doc["rows"].extend(row | {"platform": other_platform}
                                for row in list(self.doc["rows"]) if row["product"] == product)
        for row in self.doc["rows"]:
            row["evidence"] = "installed_offline"
        self.doc["projection"]["evidence"] = "installed_offline"
        wheels = {name: self.wheel(name) for name in DISTRIBUTIONS}
        proofs = {
            name: self.proof(name, rows=[row for row in self.doc["rows"] if row["product"] == name],
                             unsupported_routes=("api", "native_cli"))
            for name in PRODUCTS
        }

        supported_only = evaluate(self.doc, wheels=wheels, proofs=proofs)
        self.assertEqual(supported_only["decision"], "eligible_for_offline_opt_in")
        self.assertFalse(supported_only["dispatch_authority"])
        self.assertTrue(supported_only["gaps"])
        self.assertTrue(all(gap["status"] == "unsupported" for gap in supported_only["gaps"]))
        self.assertTrue(all(target["status"] == "verified_with_gain" for target in supported_only["targets"]))

        self.doc["targets"].append(code_target | {"route": "api"})
        requested_unsupported = evaluate(self.doc, wheels=wheels, proofs=proofs)
        self.assertEqual(requested_unsupported["decision"], "hold")
        failed = next(target for target in requested_unsupported["targets"] if target["route"] == "api")
        self.assertEqual(failed["status"], "unsupported")
        self.assertEqual(failed["summary"]["integrated"]["verified_successes"], 0)
        self.assertFalse(requested_unsupported["dispatch_authority"])

    def test_proof_refuses_foreign_or_absent_rows_even_with_a_valid_local_row(self):
        product = "code-sensei"
        wheels = {name: self.wheel(name) for name in (product, "sensei-core")}
        local = self.doc["rows"][0]
        foreign = next(row for row in self.doc["rows"] if row["product"] != product)
        for row in (foreign, local | {"evidence": "source_only"}):
            with self.subTest(product=row["product"], evidence=row["evidence"]):
                proof = self.proof(product, rows=[local, row])
                report = evaluate(self.doc, wheels=wheels, proofs={product: proof})
                self.assertEqual(report["qualifications"][product]["status"], "qualification_rows_mismatch")
                self.assertEqual(report["decision"], "hold")

    def test_proof_refuses_unsupported_route_with_unclaimed_observations(self):
        product = "code-sensei"
        wheels = {name: self.wheel(name) for name in (product, "sensei-core")}
        target = next(target for target in self.doc["targets"] if target["product"] == product)
        local = self.doc["rows"][0]
        self.doc["targets"].append(target | {"route": "api"})
        self.doc["rows"].append(local | {"route": "api"})
        proof = self.proof(product, rows=[local], unsupported_routes=("api",))
        report = evaluate(self.doc, wheels=wheels, proofs={product: proof})
        self.assertEqual(report["qualifications"][product]["status"], "qualification_unsupported_route_conflict")
        self.assertEqual(report["decision"], "hold")

    def test_missing_cost_is_distinct_from_zero(self):
        self.doc["rows"][0]["integrated"]["usage_units"] = None
        report = evaluate(self.doc)
        summary = report["targets"][0]["summary"]
        self.assertEqual(summary["standalone"]["total_cost_units"], 8)
        self.assertIsNone(summary["integrated"]["total_cost_units"])
        self.assertIsNone(summary["integrated"]["cost_per_verified_success_units"])

    def test_duplicate_cells_unknown_fields_and_local_files_fail_closed(self):
        self.doc["rows"].append(self.doc["rows"][0])
        with self.assertRaisesRegex(EvidenceError, "duplicate_cell"):
            evaluate(self.doc)
        self.doc["rows"].pop()
        self.doc["rows"][0]["host_path"] = "private-fixture-marker"
        with self.assertRaisesRegex(EvidenceError, "^invalid_evidence$"):
            evaluate(self.doc)
        evidence = self.base / "evidence.json"
        evidence.write_bytes(b'{"schema":"a","schema":"b"}')
        with self.assertRaisesRegex(EvidenceError, "duplicate_json_member"):
            read_document(evidence)
        symlink = self.base / "link.json"
        symlink.symlink_to(evidence)
        with self.assertRaisesRegex(EvidenceError, "unsafe_local_input"):
            read_document(symlink)

    def test_fixture_refuses_checks_without_explicit_observations(self):
        with (patch.object(fixture, "CHECKS", (*fixture.CHECKS, "future_check")),
              self.assertRaisesRegex(EvidenceError, "^fixture_check_set_mismatch$")):
            run_fixture()

    def test_fixture_cli_is_opt_in_and_leaves_no_state(self):
        # Keep the permanent audit hook out of the suite's interpreter.
        result = subprocess.run(
            [sys.executable, "-B", str(Path(__file__).resolve()), "MatrixTests._check_fixture_cli"],
            env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)

    def _check_fixture_cli(self):
        home, temp, cache, config, data, state, cwd = (
            self.base / name for name in ("home", "temp", "cache", "config", "data", "state", "cwd")
        )
        before = {home, temp, cache, config, data, state, cwd}
        for directory in before:
            directory.mkdir()
        env = {
            "HOME": str(home), "USERPROFILE": str(home),
            "TMPDIR": str(temp), "TMP": str(temp), "TEMP": str(temp),
            "XDG_CACHE_HOME": str(cache), "XDG_CONFIG_HOME": str(config),
            "XDG_DATA_HOME": str(data), "XDG_STATE_HOME": str(state),
            "LOCALAPPDATA": str(cache), "APPDATA": str(data),
        }
        armed = False

        def inside_temp(path, dir_fd):
            path = Path(os.fsdecode(path))
            if not path.is_absolute() and dir_fd not in (None, -1):
                # shutil uses directory-relative removes during temporary cleanup.
                opened = os.fstat(dir_fd)
                for directory in (temp, *temp.rglob("*")):
                    if directory.is_dir() and os.path.samestat(opened, directory.stat()):
                        return (directory / path).resolve().is_relative_to(temp)
                return False
            return path.resolve().is_relative_to(temp)

        def audit(event, args):
            if not armed:
                return
            if event.startswith(("socket.", "subprocess.", "os.spawn", "os.exec")):
                raise AssertionError("unexpected offline fixture activity")
            if event == "open":
                path, _, flags = args
                writing = flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
                if not writing or isinstance(path, int):
                    return
                targets = ((path, -1),)
            elif event in {"os.mkdir", "os.chmod", "os.symlink"}:
                path = args[1] if event == "os.symlink" else args[0]
                targets = ((path, args[2]),)
            elif event in {"os.remove", "os.rmdir"}:
                targets = (args,)
            elif event == "os.rename":
                source, destination, source_fd, destination_fd = args
                targets = ((source, source_fd), (destination, destination_fd))
            else:
                return
            if any(isinstance(path, int) or not inside_temp(path, dir_fd) for path, dir_fd in targets):
                raise AssertionError(f"{event}: fixture wrote outside temporary storage")

        def guarded(operation, *args):
            nonlocal armed
            try:
                armed = True
                return operation(*args)
            finally:
                armed = False

        sys.addaudithook(audit)
        with tempfile.TemporaryDirectory(dir=self.base) as outside, tempfile.TemporaryDirectory(dir=temp) as inside:
            source = Path(inside) / "source"
            source.write_bytes(b"synthetic")
            canary = Path(outside) / "canary"
            canary.write_bytes(b"unchanged")
            absent = Path(outside) / "absent"
            empty = Path(outside) / "empty"
            empty.mkdir()
            for operation, event, args in (
                (os.rename, "os.rename", (source, absent)),
                (os.rename, "os.rename", (canary, source)),
                (os.replace, "os.rename", (source, canary)),
                (os.remove, "os.remove", (canary,)),
                (os.rmdir, "os.rmdir", (empty,)),
                (os.chmod, "os.chmod", (canary, 0o400)),
                (os.symlink, "os.symlink", (source, absent)),
            ):
                with self.subTest(operation=operation.__name__, args=args):
                    with self.assertRaises(AssertionError) as blocked:
                        guarded(operation, *args)
                    self.assertEqual(str(blocked.exception), f"{event}: fixture wrote outside temporary storage")
            self.assertEqual(source.read_bytes(), b"synthetic")
            self.assertEqual(canary.read_bytes(), b"unchanged")
            self.assertTrue(empty.is_dir())
            self.assertFalse(absent.exists())

        with (patch.dict(os.environ, env, clear=True), patch.object(tempfile, "tempdir", str(temp)),
              patch.object(sys, "dont_write_bytecode", True), contextlib.chdir(cwd),
              contextlib.redirect_stdout(io.StringIO()) as out,
              contextlib.redirect_stderr(io.StringIO())):
            with self.assertRaises(SystemExit) as missing:
                guarded(main, [])
            code = guarded(main, ["--fixture"])
        self.assertEqual(missing.exception.code, 2)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["decision"], "fixture_only")
        self.assertEqual(set(self.base.rglob("*")), before)


if __name__ == "__main__":
    unittest.main()
