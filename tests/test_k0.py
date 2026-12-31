import json
import math
import os
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from dataclasses import asdict, replace
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch

from sensei_core.benchmark import Selection, full_scope, run, stable
from sensei_core.benchmark.histories import _git, build_history


class Benchmark(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(
            files("sensei_core.benchmark").joinpath("report.schema.json").read_bytes()
        )
        cls.requests = {}

        def capture(request):
            cls.requests[request.revision] = request
            return full_scope(request)

        cls.report = run(capture, split="all")
        cls.rows = {row["case"]: row for row in cls.report["cases"]}

    def test_reproducible_complete_baseline(self):
        self.assertTrue(self.report["passed"])
        self.assertEqual(stable(self.report), stable(run(split="all")))
        self.assertEqual(len(self.requests), 10)
        self.assertRegex(self.report["corpus_digest"], r"^[a-f0-9]{64}$")
        self.assertEqual(len({row["tree"] for row in self.rows.values()}), 10)
        self.assertEqual({r["split"] for r in self.rows.values()}, {"tuning", "evaluation"})
        self.assertEqual(len({r["role"] for r in self.rows.values()}), 4)
        self.assertEqual(len({r["profile"] for r in self.rows.values()}), 6)
        for row in self.rows.values():
            self.assertEqual(row["stage_bytes"]["inventory"], row["stage_bytes"]["retrieved"])
            self.assertEqual(row["work"]["inventory_files"], row["work"]["selected_files"])
            self.assertEqual(row["work"]["model_calls"], 0)
            self.assertEqual(row["stage_bytes"]["dispatch"], 0)
            self.assertIsNone(row["observed"]["provider_cost"])
            self.assertIsNone(row["observed"]["runtime_attempts"])
            self.assertGreaterEqual(row["observed"]["selector_ns"], 0)
        self.assertIsNone(self.rows["imports"]["optional_precision"])
        self.assertEqual(self.rows["cache"]["optional_precision"], 0.5)

    def test_history_matches_authorized_blobs_and_rename(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "repo"
            with patch.dict(os.environ, {"GIT_DIR": "ignored", "GIT_AUTHOR_NAME": "ignored"}):
                revision, _, _ = build_history(root, "rounding")
            self.assertEqual(_git(root, "rev-list", "--count", "HEAD").strip(), b"2")
            self.assertIn(
                b"R100\thandler.py\tcheckout.py",
                _git(root, "diff", "-M", "--name-status", "HEAD^", "HEAD"),
            )
            for path, text in self.requests[revision].candidates:
                self.assertEqual(_git(root, "show", f"HEAD:{path}"), text.encode())
            self.assertIn(b".hidden", _git(root, "ls-tree", "HEAD"))

    def test_selector_has_no_labels_hidden_content_or_solution(self):
        for request in self.requests.values():
            self.assertEqual(
                set(asdict(request)),
                {"profile", "role", "task", "revision", "tree", "byte_limit", "candidates"},
            )
            data = json.dumps(asdict(request))
            for forbidden in (".hidden", "Private synthetic", "residual_gateway", "no_change"):
                self.assertNotIn(forbidden, data)
        self.assertNotIn(".hidden", json.dumps(self.report))

    def assert_report_shape(self, value, spec):
        """Check the closed shapes and constraints used by this report, offline."""
        if "$ref" in spec:
            spec = self.schema["$defs"][spec["$ref"].removeprefix("#/$defs/")]
        if "const" in spec:
            self.assertIs(type(value), type(spec["const"]))
            self.assertEqual(value, spec["const"])
            return
        if "enum" in spec:
            self.assertIn(value, spec["enum"])
            return
        kinds = spec["type"]
        if isinstance(kinds, str):
            kinds = [kinds]
        if value is None:
            self.assertIn("null", kinds)
            return
        (kind,) = [name for name in kinds if name != "null"]
        if kind == "object":
            self.assertIs(type(value), dict)
            self.assertFalse(spec["additionalProperties"])
            self.assertEqual(set(value), set(spec["required"]))
            for name, item in value.items():
                self.assert_report_shape(item, spec["properties"][name])
        elif kind == "array":
            self.assertIs(type(value), list)
            self.assertGreaterEqual(len(value), spec["minItems"])
            for item in value:
                self.assert_report_shape(item, spec["items"])
        elif kind == "string":
            self.assertIs(type(value), str)
            self.assertRegex(value, spec["pattern"])
        elif kind == "boolean":
            self.assertIs(type(value), bool)
        else:
            self.assertIn(kind, ("integer", "number"))
            self.assertIn(type(value), (int,) if kind == "integer" else (int, float))
            self.assertTrue(math.isfinite(value))
            self.assertGreaterEqual(value, spec["minimum"])
            if "maximum" in spec:
                self.assertLessEqual(value, spec["maximum"])

    def test_reject_report_shape_regressions(self):
        for section, field, value in (
            (None, "decision", "unknown"),
            (None, "mandatory_recall", 1.1),
            (None, "optional_precision", -1),
            ("work", "matched", True),
            ("stage_bytes", "dispatch", 1),
            ("observed", "extra", 0),
        ):
            with self.subTest(section=section, field=field):
                report = deepcopy(self.report)
                row = report["cases"][0]
                target = row if section is None else row[section]
                target[field] = value
                with self.assertRaises(AssertionError):
                    self.assert_report_shape(report, self.schema)
        report = deepcopy(self.report)
        del report["cases"][0]["observed"]["cpu_ns"]
        with self.assertRaises(AssertionError):
            self.assert_report_shape(report, self.schema)

    def test_schema_and_holds(self):
        self.assert_report_shape(self.report, self.schema)
        self.assertTrue(self.rows["missing"]["passed"])
        self.assertEqual(self.rows["missing"]["work"]["matched"], 1)
        self.assertEqual(self.rows["missing"]["work"]["obligations"], 2)
        self.assertEqual(self.rows["missing"]["reason"], "missing_peer")
        self.assertEqual(self.rows["missing"]["mandatory_recall"], 0.5)
        self.assertEqual(self.rows["missing"]["work"]["unavailable"], 1)
        self.assertEqual(self.rows["missing"]["forbidden_selections"], 0)
        cap = self.rows["capacity"]
        self.assertEqual(cap["reason"], "capacity")
        self.assertGreater(cap["stage_bytes"]["preview"], cap["byte_limit"])
        for name, before, after, decision in (
            ("north", 27, 9, "hold"),
            ("south", 9, 3, "allow"),
            ("west", 3, 3, "no_change"),
        ):
            row = self.rows[name]
            self.assertEqual(
                row["static_projection"], {"before": before, "after": after, "limit": 3}
            )
            self.assertEqual(row["decision"], decision)
        self.assertEqual(self.rows["north"]["reason"], "residual_gateway")

    def test_holds_require_the_right_reason_and_all_available_evidence(self):
        def hold(request):
            answer = full_scope(request)
            if answer.reason == "missing_peer":
                return replace(answer, ids=())
            return replace(answer, decision="hold", reason="missing_peer")

        rows = {row["case"]: row for row in run(hold)["cases"]}
        self.assertFalse(rows["missing"]["passed"])
        self.assertEqual(rows["missing"]["mandatory_recall"], 0)
        self.assertFalse(rows["expiry"]["passed"])
        self.assertEqual(rows["expiry"]["mandatory_recall"], 1)
        self.assertEqual(rows["expiry"]["false_holds"], 1)

    def test_external_selection_vectors_and_alternative(self):
        fixture = Path(__file__).resolve().parents[1] / "evaluation" / "fixtures" / "feed.json"
        vectors = json.loads(fixture.read_bytes())
        for key in ("positive", "alternative", "incomplete", "unauthorized"):

            def select(request, key=key):
                answer = full_scope(request)
                if request.revision == vectors["revision"]:
                    return replace(answer, ids=tuple(vectors[key]))
                return answer

            report = run(select, split="tuning")
            self.assertEqual(report["passed"], key in ("positive", "alternative"))
            feed = next(r for r in report["cases"] if r["case"] == "feed")
            self.assertEqual(feed["forbidden_selections"], int(key == "unauthorized"))
            if key == "incomplete":
                self.assertLess(feed["mandatory_recall"], 1)
            elif report["passed"]:
                self.assertEqual(feed["optional_precision"], 1)

    def test_manifest_changes_fail_before_selection(self):
        root = files("sensei_core.benchmark")
        for filename, case, field, value in (
            ("tasks.json", "feed", "scope", ["feed.py"]),
            ("tasks.json", "rounding", "task", "canary"),
            ("oracles.json", "imports", "decision", "hold"),
            ("oracles.json", "feed", "required", [["feed.py"]]),
        ):
            data = {
                name: json.loads(root.joinpath(name).read_bytes())
                for name in ("tasks.json", "oracles.json")
            }
            data[filename][case][field] = value
            with (
                self.subTest(field=field),
                patch("sensei_core.benchmark._resource", side_effect=data.__getitem__),
                self.assertRaisesRegex(ValueError, "corpus identity mismatch"),
            ):
                run(lambda _: self.fail("unverified manifest reached selector"))

    def test_malformed_answers_fail_without_echo_or_interrupted_scoring(self):
        malformed = iter(
            (
                lambda _: None,
                lambda answer: replace(answer, ids=dict.fromkeys(answer.ids, "canary")),
                lambda _: Selection((["canary"],), "allow"),
                lambda _: Selection(("canary",), ["canary"]),
                lambda _: Selection((), "hold", {"canary": 1}),
            )
        )

        def select(request):
            answer = full_scope(request)
            change = next(malformed, None)
            return change(answer) if change else answer

        report = run(select, split="all")
        self.assertFalse(report["passed"])
        self.assertNotIn("canary", json.dumps(report))
        self.assertEqual(len(report["cases"]), 10)
        for row in report["cases"][:5]:
            self.assertFalse(row["passed"])
            self.assertEqual((row["decision"], row["reason"]), ("invalid", "mismatch"))
        self.assertTrue(all(row["passed"] for row in report["cases"][5:]))

    def test_duplicate_ids_cannot_pass_despite_full_coverage(self):
        def duplicate(request):
            answer = full_scope(request)
            return replace(answer, ids=answer.ids + answer.ids[:1])

        report = run(duplicate, split="tuning")
        self.assertTrue(all(not row["passed"] for row in report["cases"]))
        self.assertTrue(all(row["mandatory_recall"] == 1 for row in report["cases"]))

    def test_negative_controls(self):
        for control in ("always-hold", "unauthorized", "incomplete"):
            proc = subprocess.run(
                [sys.executable, "-m", "sensei_core.benchmark", "--control", control],
                check=False,
                capture_output=True,
                timeout=45,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            report = json.loads(proc.stdout)
            self.assert_report_shape(report, self.schema)
            self.assertFalse(report["passed"])
            self.assertNotIn(b".hidden", proc.stdout)
            self.assertEqual({row["split"] for row in report["cases"]}, {"evaluation"})
            if control == "always-hold":
                self.assertTrue(any(row["false_holds"] for row in report["cases"]))
            if control == "unauthorized":
                self.assertTrue(all(row["forbidden_selections"] for row in report["cases"]))
            if control == "incomplete":
                self.assertTrue(all(row["mandatory_recall"] == 0 for row in report["cases"]))

    def test_mismatched_git_pin_fails_before_selector_and_cleans_up(self):
        roots = []

        def mismatched(root, name):
            roots.append(root)
            root.mkdir()
            return "0" * 40, "0" * 40, {}

        with (
            patch("sensei_core.benchmark.build_history", side_effect=mismatched),
            self.assertRaisesRegex(ValueError, "fixture identity mismatch"),
        ):
            run(lambda _: self.fail("unverified request reached selector"))
        self.assertTrue(roots)
        self.assertFalse(roots[0].parent.exists())

    def test_safe_diagnostics(self):
        for args in (["--split", "invalid-canary"], []):
            proc = subprocess.run(
                [sys.executable, "-m", "sensei_core.benchmark", *args],
                check=False,
                capture_output=True,
                env={**os.environ, "PATH": "invalid-canary"},
                timeout=15,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn(b"invalid-canary", proc.stderr)
            self.assertNotIn(b"Traceback", proc.stderr)
            self.assertFalse(proc.stdout)
