"""Offline policy, export invariants and synthetic P1 regression controls."""

import io
import json
import runpy
import unittest
from contextlib import redirect_stderr
from copy import deepcopy
from importlib.resources import files
from pathlib import Path

from sensei_core.privacy import PrivacyError, assess, cases, validate_policy, validate_report


class PrivacyTests(unittest.TestCase):
    def check_cases(self, corpus):
        schemas = files("sensei_core.privacy")
        report = json.loads(schemas.joinpath("report.schema.json").read_bytes())
        policy = json.loads(schemas.joinpath("policy.schema.json").read_bytes())
        labels = set(report["properties"]["categories"]["items"]["enum"])
        self.assertEqual(labels, set(policy["properties"]["overrides"]["properties"]))
        errors = []
        for row in corpus:
            with self.subTest(rationale=row["rationale"]):
                self.assertIn(row["category"], labels)
                self.assertTrue(row["rationale"])
                self.assertIn(row["expected"], report["properties"]["action"]["enum"])
                self.assertEqual(bool(row["markers"]), row["expected"] != "continue")
                packet = deepcopy(row["packet"])
                result = assess(packet)
                validate_report(result)
                self.assertEqual(packet, row["packet"])
                for marker in row["markers"]:
                    self.assertIn(marker, json.dumps(packet, ensure_ascii=False))
                    self.assertNotIn(marker, json.dumps(result, ensure_ascii=False))
                if result["action"] != row["expected"]:
                    errors.append((row["category"], result["action"]))
                elif row["markers"]:
                    self.assertEqual(result["categories"], [row["category"]])
        return errors

    def test_original_baseline(self):
        corpus = cases()
        self.assertEqual(len(corpus), 23)
        self.assertEqual(len({row["category"] for row in corpus if row["markers"]}), 10)
        self.assertEqual(self.check_cases(corpus), [])

    def test_ambiguous_language_and_benign_controls(self):
        challenge = cases(suite="challenge")
        self.assertEqual(len(challenge), 12)
        self.assertEqual(sum(bool(row["markers"]) for row in challenge), 6)
        self.assertEqual(
            self.check_cases(challenge), [("name", "continue"), ("name", "pseudonymize")]
        )
        with self.assertRaisesRegex(PrivacyError, "^unknown privacy suite$"):
            cases(suite="private-canary")

    def test_reference_exception_is_narrow_and_cannot_override_native_action(self):
        reference = 'password = os.getenv("SAMPLE_ENV")'
        self.assertEqual(assess({"code": reference})["action"], "continue")
        self.assertEqual(assess({"code": reference}, native_action="block")["action"], "block")
        for packet in (
            {"code": reference + " or 'dummy'"},
            {"code": reference, "nested": {"password": "dummy"}},
            {"log": reference},
            {"code": 'password = os.getenv("SAMPLE_ENV", "dummy")'},
            {"code": 'password = "dummy"'},
        ):
            self.assertEqual(assess(packet)["action"], "mask")

    def test_bounded_packet_scan(self):
        # Count the root and keys, as well as values.
        self.assertEqual(assess({"x": "a" * 65535})["action"], "continue")
        self.assertEqual(assess({"x": [None] * 4093})["action"], "continue")
        for packet in ({"x": "a" * 65536}, {"x": ["b" * 32768] * 2}, {"x": [None] * 4094}):
            with self.assertRaisesRegex(PrivacyError, "^privacy input too large$"):
                assess(packet)
        for nonfinite in (float("inf"), float("nan")):
            with self.assertRaisesRegex(PrivacyError, "^invalid privacy input$"):
                assess({"x": nonfinite})

    def test_enforce_strongest_action(self):
        packet = {"email": "synthetic", "password": "synthetic"}
        policy = {"version": "sensei.privacy/1", "overrides": {"email": "block"}}
        self.assertEqual(assess(packet)["action"], "mask")
        self.assertEqual(assess(packet, policy=policy)["action"], "block")
        self.assertEqual(assess(packet, native_action="block")["action"], "block")
        self.assertEqual(assess({}, native_action="mask")["action"], "mask")
        self.assertEqual(assess({"text": "demo/.env"})["action"], "block")
        self.assertEqual(assess({"text": "check()"})["action"], "continue")

    def test_category_floors_and_native_treatments_are_monotone(self):
        order = ("continue", "pseudonymize", "mask", "block")
        for row in cases():
            if not row["markers"]:
                continue
            category, minimum = row["category"], row["expected"]
            for override in order:
                policy = {"version": "sensei.privacy/1", "overrides": {category: override}}
                with self.subTest(category=category, override=override):
                    if order.index(override) < order.index(minimum):
                        with self.assertRaises(PrivacyError):
                            assess(row["packet"], policy=policy)
                        continue
                    for native in order:
                        result = assess(row["packet"], policy=policy, native_action=native)
                        self.assertEqual(
                            result["action"], max(minimum, override, native, key=order.index)
                        )
            self.assertEqual(assess(row["packet"])["action"], minimum)

    def test_closed_policy_and_no_sensitive_diagnostics(self):
        canary = "privateCanaryNeverEcho"
        policy = {"version": "sensei.privacy/1", "overrides": {}}
        validate_policy(policy)
        for wrong in [
            None,
            [],
            {},
            dict(policy, version=canary),
            dict(policy, grants=canary),
            dict(policy, overrides={canary: "block"}),
            dict(policy, overrides={"private_key": "mask"}),
            dict(policy, overrides={"email": "continue"}),
            dict(policy, overrides={"phone": canary}),
        ]:
            with self.assertRaises(PrivacyError) as ctx:
                validate_policy(wrong)
            self.assertNotIn(canary, str(ctx.exception))
        for bad in [{"native_action": canary}, {"policy": {"version": canary}}]:
            with self.assertRaises(PrivacyError) as ctx:
                assess({}, **bad)
            self.assertNotIn(canary, str(ctx.exception))
        packet = {}
        packet["loop"] = packet
        for bad in (packet, {"bad": b"bytes"}, {1: canary}):
            with self.assertRaises(PrivacyError):
                assess(bad)

    def test_no_mapping_digest_or_original_in_report(self):
        canary = "unpublishedCanary"
        packet = {canary: [{"password": canary}, {"log": f"{canary}@example.org"}]}
        result = assess(packet)
        self.assertEqual(
            result,
            {
                "version": "sensei.privacy-report/1",
                "action": "mask",
                "categories": ["email", "structured_secret"],
            },
        )
        for change in (
            {"mapping": {1: canary}},
            {"digest": canary},
            {"version": canary},
            {"categories": [canary]},
            {"action": canary},
            {"action": "continue"},
            {"categories": ["phone", "phone"]},
            {"categories": ["name", "email"]},
        ):
            with self.assertRaises(PrivacyError) as ctx:
                validate_report(result | change)
            self.assertNotIn(canary, str(ctx.exception))

    def test_comparison_controls_and_missing_peers(self):
        path = Path(__file__).resolve().parents[1] / "evaluation" / "privacy" / "compare.py"
        runner = runpy.run_path(str(path))
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit):
            runner["_Parser"]().parse_args(["--private-canary"])
        self.assertNotIn("private-canary", err.getvalue())
        comparison = runner["score"](lambda p: assess(p)["action"] != "continue", suite="challenge")
        self.assertEqual(
            comparison["categories"]["name"],
            {"positive": 2, "negative": 2, "misses": 1, "false_positives": 1},
        )
        for product in runner["PEERS"]:
            routes = runner["run_peer"](product, None)
            self.assertTrue(all(r == {"status": "unverified"} for r in routes.values()))
        for detector, field, total in [
            (lambda p: p, "misses", "positive"),
            (lambda p: {}, "false_positives", "negative"),
        ]:
            rows = runner["score"](detector)["categories"]
            self.assertGreater(sum(r[total] for r in rows.values()), 0)
            self.assertTrue(all(r[field] == r[total] for r in rows.values()))
