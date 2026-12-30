"""Offline policy, export invariants and synthetic P1 regression controls."""

import json
import runpy
import unittest
from copy import deepcopy
from importlib.resources import files
from pathlib import Path

from sensei_core.privacy import PrivacyError, assess, cases, validate_policy, validate_report


class PrivacyTests(unittest.TestCase):
    def test_labeled_cases_and_known_errors(self):
        corpus = cases()
        schemas = files("sensei_core.privacy")
        report = json.loads(schemas.joinpath("report.schema.json").read_bytes())
        policy = json.loads(schemas.joinpath("policy.schema.json").read_bytes())
        labels = set(report["properties"]["categories"]["items"]["enum"])
        self.assertEqual(labels, set(policy["properties"]["overrides"]["properties"]))
        self.assertEqual(labels, {row["category"] for row in corpus if row["markers"]})
        errors = []
        for row in corpus:
            with self.subTest(rationale=row["rationale"]):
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
        self.assertEqual(
            errors, [("name", "continue"), ("address", "continue"), ("structured_secret", "mask")]
        )

    def test_enforce_strongest_action(self):
        packet = {"email": "synthetic", "password": "synthetic"}
        policy = {"version": "sensei.privacy/1", "overrides": {"email": "block"}}
        self.assertEqual(assess(packet)["action"], "mask")
        self.assertEqual(assess(packet, policy=policy)["action"], "block")
        self.assertEqual(assess(packet, native_action="block")["action"], "block")
        self.assertEqual(assess({}, native_action="mask")["action"], "mask")
        self.assertEqual(assess({"text": "demo/.env"})["action"], "block")
        self.assertEqual(assess({"text": "check()"})["action"], "continue")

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
