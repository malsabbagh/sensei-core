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
            forged = {"body": probe["_DIRTY"].replace(probe["_CANARY"], "[SENSEI-" + "0" * 32 + "-1]")}
            self.assertEqual(
                verifier.check_projection(forged, lambda: verifier(forged), PrivacyError), "held",
            )
            self.assertTrue(verifier.changed_seen)
            self.assertFalse(verifier.changed_verified)
            issued = session.sanitize({"body": probe["_DIRTY"]})
            self.assertEqual(
                verifier.check_projection(issued, lambda: verifier(issued), PrivacyError), "allowed",
            )
            self.assertTrue(verifier.changed_verified)

    def test_lookalike_that_passes_core_screening_is_not_a_projection(self):
        probe = runpy.run_path(str(_PROBES / "check_privacy.py"))
        with PrivacySession() as session:
            verifier = probe["Evidence"](session.require_clean)
            lookalike = {"body": probe["_DIRTY"].replace(probe["_CANARY"], "[SENSEI-NOT-A-SESSION-ALIAS]")}
            self.assertIsNone(session.require_clean(lookalike))
            with self.assertRaisesRegex(probe["ContractError"], "^changed_canary_unclean$"):
                verifier.check_projection(lookalike, lambda: verifier(lookalike), PrivacyError)
            self.assertFalse(verifier.changed_seen)
            self.assertFalse(verifier.changed_verified)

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
                        verifier.check_projection(packet, lambda v=verifier: v(packet), PrivacyError)
                    self.assertTrue(verifier.changed_seen)
                    self.assertFalse(verifier.changed_verified)

    def test_only_an_allowed_verified_projection_passes_the_probe(self):
        probe = runpy.run_path(str(_PROBES / "check_privacy.py"))
        main = probe["main"]
        for changed, verification, expected_status, expected_code in (
            ("allowed", "exact", "passed", 0),
            ("allowed", "absent", "failed", 1),
            ("allowed", "different_packet", "failed", 1),
            ("allowed", "changed_after_verification", "failed", 1),
            ("held", "exact", "projection_held", 1),
            ("held", "absent", "projection_held", 1),
            ("unexpected", "exact", "failed", 1),
        ):
            with self.subTest(changed=changed, verification=verification):
                def check(_module, session, verify, aliases, *, changed=changed, verification=verification):
                    with session as active:
                        packet = active.sanitize({"body": probe["_DIRTY"], "retry": False})

                        def at_boundary():
                            if verification == "different_packet":
                                verify({**packet, "retry": True})
                            elif verification != "absent":
                                verify(packet)
                            if verification == "changed_after_verification":
                                packet["retry"] = True
                            if changed == "held":
                                raise PrivacyError("fixture_hold")

                        observed = verify.check_projection(packet, at_boundary, PrivacyError)
                    status = changed if changed == "unexpected" else observed
                    return "held", status, "held", dict.fromkeys(aliases, "held")

                products = {name: ("sys", check) for name in probe["_PRODUCTS"]}
                with (
                    patch.dict(main.__globals__, {"_PRODUCTS": products}),
                    patch.object(sys, "addaudithook"),
                    contextlib.redirect_stdout(io.StringIO()) as result,
                ):
                    self.assertEqual(main(), expected_code)
                self.assertEqual(json.loads(result.getvalue())["status"], expected_status)
