"""Regression checks for isolated W3 probe entry points and privacy evidence."""

import contextlib
import io
import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sensei_core.privacy import PrivacyError, PrivacySession

_PROBES = Path(__file__).resolve().parents[1] / "evaluation" / "snapshots"


class SnapshotProbeTests(unittest.TestCase):
    def test_isolated_installed_entry_loads_its_evaluator_from_outside_checkout(self):
        with tempfile.TemporaryDirectory() as temporary:
            pins = Path(temporary) / "invalid-builds.json"
            pins.write_text("{}", encoding="utf-8")
            outcome = subprocess.run(
                [sys.executable, "-IB", str(_PROBES / "installed.py"), "--builds", str(pins),
                 "--wheel", f"sensei-core={os.devnull}"],
                cwd=temporary, capture_output=True, check=False, timeout=10,
            )
        self.assertEqual(outcome.returncode, 1)
        self.assertEqual(outcome.stderr, b"")
        self.assertEqual(json.loads(outcome.stdout), {"passed": False, "decision": "hold"})

    def test_forged_marker_does_not_count_as_verified_projection(self):
        probe = runpy.run_path(str(_PROBES / "check_privacy.py"))
        with PrivacySession() as session:
            verifier = probe["Evidence"](session.require_clean)
            forged = {"body": probe["_TEXT"] + " [SENSEI-" + "0" * 32 + "-1]"}
            with self.assertRaises(PrivacyError):
                verifier(forged)
            self.assertTrue(verifier.changed_seen)
            self.assertFalse(verifier.changed_verified)
            verifier(session.sanitize({"body": probe["_DIRTY"]}))
            self.assertTrue(verifier.changed_verified)

    def test_malformed_verifier_result_refuses_an_issued_projection(self):
        probe = runpy.run_path(str(_PROBES / "check_privacy.py"))
        with PrivacySession() as session:
            packet = session.sanitize({"body": probe["_DIRTY"]})
            for unexpected in (False, True, {"status": "verified"}):
                with self.subTest(unexpected=unexpected):
                    verifier = probe["Evidence"](lambda _, result=unexpected: result)
                    with self.assertRaisesRegex(
                        probe["ContractError"], "^privacy_verifier_invalid_result$"
                    ):
                        verifier(packet)
                    self.assertTrue(verifier.changed_seen)
                    self.assertFalse(verifier.changed_verified)

    def test_only_an_allowed_verified_projection_passes_the_probe(self):
        probe = runpy.run_path(str(_PROBES / "check_privacy.py"))
        main = probe["main"]
        for changed, verify_alias, expected_status, expected_code in (
            ("allowed", True, "passed", 0),
            ("allowed", False, "failed", 1),
            ("held", True, "projection_held", 1),
            ("unexpected", True, "failed", 1),
        ):
            with self.subTest(changed=changed, verify_alias=verify_alias):
                def check(_module, session, verify, aliases, status=changed, run_verifier=verify_alias):
                    if run_verifier:
                        with session as active:
                            verify(active.sanitize({"body": probe["_DIRTY"]}))
                    return "held", status, "held", dict.fromkeys(aliases, "held")

                products = {name: ("sys", check) for name in probe["_PRODUCTS"]}
                with (
                    patch.dict(main.__globals__, {"_PRODUCTS": products}),
                    patch.object(sys, "addaudithook"),
                    contextlib.redirect_stdout(io.StringIO()) as result,
                ):
                    self.assertEqual(main(), expected_code)
                self.assertEqual(json.loads(result.getvalue())["status"], expected_status)
