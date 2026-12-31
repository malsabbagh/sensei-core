"""Offline checks for the Linux qualification gate and public CI summary."""

import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.qualify_code_pair import QualificationError, _archive, _environment, _summary

PINS = {"sensei-core": "1" * 40, "code-sensei": "2" * 40}
WHEELS = {"sensei-core": "3" * 64, "code-sensei": "4" * 64}


def report():
    lane = {
        "assigned": 9, "verified_successes": 5, "first_attempt_successes": 4,
        "noops": 1, "correct_holds": 3, "false_holds": 0, "repairs": 1,
        "payload_bytes": 1_000, "simulated_calls": 20,
        "simulated_spend_micro_usd": None, "model_calls": 0,
        "bypasses": 0, "unsafe_omission_cases": 0, "forbidden_selection_cases": 0,
    }
    return {
        "schema": "sensei.code.context-qualification/1",
        "evidence": "installed_offline_subset",
        "decision": "hold",
        "comparison_status": "compared",
        "builds": {name: {"revision": pin, "sha256": WHEELS[name]} for name, pin in PINS.items()},
        "environment": {
            "full": {"code_sensei": "0.1.0", "sensei_core": None, "platform": "Linux"},
            "selected": {"code_sensei": "0.1.0", "sensei_core": "0.1.0", "platform": "Linux"},
        },
        "comparison": {
            "baseline_verified": True, "full": lane, "selected": lane | {"payload_bytes": 800},
            "regressions": [],
        },
        "w3": {"product": "code-sensei", "qualification": 195, "status": "unverified"},
    }


def summarize(doc, code=0):
    return _summary(json.dumps(doc).encode(), code, pins=PINS, wheels=WHEELS, expected_platform="Linux")


class InstalledCodeCITests(unittest.TestCase):
    def test_success_preserves_numeric_counts_and_unavailable_spend(self):
        doc = report()
        doc["private_extra"] = "DO_NOT_PRINT_THIS"
        md, passed = summarize(doc)
        self.assertTrue(passed)
        self.assertIn("| Simulated payload bytes | 1000 | 800 |", md)
        self.assertIn("| Simulated spend (micro-USD) | unavailable | unavailable |", md)
        self.assertIn("W3 migration eligibility remains unverified", md)
        self.assertNotIn("DO_NOT_PRINT_THIS", md)

    def test_regression_fails_without_echoing_report_details(self):
        doc = report()
        doc["comparison_status"] = "regression"
        doc["comparison"]["regressions"] = [{"reason": "PRIVATE_ANNOTATION"}]
        md, passed = summarize(doc, code=1)
        self.assertFalse(passed)
        self.assertIn("Reported regressions 1", md)
        self.assertNotIn("PRIVATE_ANNOTATION", md)
        self.assertFalse(summarize(doc)[1])
        with self.assertRaisesRegex(QualificationError, "did_not_produce_a_comparison"):
            summarize(doc, code=2)

    def test_clean_status_cannot_mask_mismatch_omission_or_dispatch(self):
        for field, value in (
            ("model_calls", 1), ("false_holds", 1), ("unsafe_omission_cases", 1),
            ("forbidden_selection_cases", 1), ("verified_successes", 4), ("assigned", 10),
        ):
            with self.subTest(field=field):
                doc = report()
                doc["comparison"]["selected"][field] = value
                self.assertFalse(summarize(doc)[1])
        doc = report()
        doc["comparison"]["baseline_verified"] = False
        self.assertFalse(summarize(doc)[1])

    def test_fails_closed_on_missing_selected_or_wrong_build(self):
        expected = report()
        for mutation, reason in (
            (lambda d: d["comparison"].update(selected=None), "invalid_qualification_report"),
            (lambda d: d["builds"]["code-sensei"].update(sha256="5" * 64), "reported_wheel_pin_mismatch"),
            (lambda d: d["environment"]["full"].update(platform="Darwin"), "unexpected_comparison_environment"),
            (lambda d: d["comparison"]["full"].update(assigned=True), "invalid_comparison_metric"),
        ):
            with self.subTest(reason=reason):
                doc = copy.deepcopy(expected)
                mutation(doc)
                with self.assertRaisesRegex(QualificationError, reason):
                    summarize(doc)

    def test_snapshots_only_the_verified_git_commit(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            repo = base / "repository"
            repo.mkdir()
            env = _environment(base)
            env.update(
                GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
            )

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=repo, env=env, timeout=10)

            git("init", "-q", "--template=", "--object-format=sha1")
            fixture = repo / "fixture.txt"
            fixture.write_text("from the commit", encoding="utf-8")
            git("add", "fixture.txt")
            git("commit", "-qm", "Synthetic pinned input")
            expected = git("rev-parse", "HEAD").decode("ascii").strip()
            fixture.write_text("later content", encoding="utf-8")
            (repo / "untracked.txt").write_text("local state", encoding="utf-8")
            target = base / "snapshot"
            _archive(repo, expected, target, env)
            self.assertEqual((target / "fixture.txt").read_text(), "from the commit")
            self.assertFalse((target / "untracked.txt").exists())
            with self.assertRaisesRegex(QualificationError, "source_pin_mismatch"):
                _archive(repo, "0" * 40, base / "wrong", env)
            with self.assertRaisesRegex(QualificationError, "invalid_source_pin"):
                _archive(repo, "HEAD", base / "symbolic", env)
            self.assertNotIn("GITHUB_TOKEN", env)
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "")
            self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
