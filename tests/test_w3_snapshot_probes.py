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
from unittest.mock import Mock, patch

from sensei_core.privacy import PrivacyError, PrivacySession

_PROBES = Path(__file__).resolve().parents[1] / "evaluation" / "snapshots"


class SnapshotProbeTests(unittest.TestCase):
    def test_isolated_installed_entry_loads_its_evaluator_from_outside_checkout(self):
        names = ("sensei-core", "code-sensei", "manager-sensei", "review-sensei", "qa-sensei")
        builds = {
            name: {"revision": "a" * 40, "version": "1.0", "sha256": "b" * 64}
            for name in names
        }
        missing_pin = {name: build for name, build in builds.items() if name != "qa-sensei"}
        invalid_pin = {**builds, "qa-sensei": {**builds["qa-sensei"], "sha256": "invalid"}}
        with tempfile.TemporaryDirectory() as temporary:
            pins = Path(temporary).resolve() / "builds.json"
            argv = [sys.executable, "-IB", str(_PROBES / "installed.py"), "--builds", str(pins)]
            for name in names:
                argv.extend(("--wheel", f"{name}={os.devnull}"))
            for label, document, reason in (
                ("missing_pin", json.dumps(missing_pin), "invalid_build_pins"),
                ("invalid_pin", json.dumps(invalid_pin), "invalid_build_pins"),
                ("invalid_json", "{", "invalid_build_pins"),
                ("unusable_wheels", json.dumps(builds), "installed_verification_failed"),
            ):
                with self.subTest(case=label):
                    pins.write_text(document, encoding="utf-8")
                    outcome = subprocess.run(
                        argv, cwd=temporary, capture_output=True, check=False, timeout=10,
                    )
                    self.assertEqual(outcome.returncode, 1, outcome.stderr)
                    self.assertEqual(outcome.stderr, b"")
                    self.assertEqual(json.loads(outcome.stdout), {
                        "passed": False, "decision": "hold", "reason": reason,
                    })

    def test_privacy_probe_installs_a_real_offline_audit_hook(self):
        # Keep the permanent hook in a separate process with no site packages.
        # Synthetic events exercise the hook without performing the operations.
        script = """
import runpy
import sys

probe = runpy.run_path(sys.argv[1])
if probe["main"]() != 1:
    raise AssertionError("Expected the missing backend to put the isolated probe on hold")
sys.audit("fixture.safe_event")
effects = ("socket.__new__", "socket.connect", "subprocess.Popen", "os.system", "os.posix_spawn")
for event in effects:
    try:
        sys.audit(event)
    except probe["ContractError"] as error:
        if str(error) != "offline_effect_refused":
            raise
    else:
        raise AssertionError(f"Audit hook allowed {event}")
"""
        with tempfile.TemporaryDirectory() as temporary:
            outcome = subprocess.run(
                [sys.executable, "-ISB", "-c", script, str(_PROBES / "check_privacy.py")],
                cwd=temporary, capture_output=True, check=False, timeout=10,
            )
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        self.assertEqual(outcome.stderr, b"")
        self.assertEqual(json.loads(outcome.stdout)["reason"], "core_backend_unavailable")

    def test_privacy_probe_dispatches_the_four_registered_product_checks(self):
        probe = runpy.run_path(str(_PROBES / "check_privacy.py"))
        main = probe["main"]
        expected = {
            "code": ("code_sensei.outbound_privacy", probe["_code"]),
            "manager": ("manager_sensei.outbound_privacy", probe["_manager"]),
            "qa": ("qasensei_v2.outbound_privacy", probe["_qa"]),
            "review": ("review_sensei.outbound_privacy", probe["_review"]),
        }
        self.assertEqual(probe["_PRODUCTS"], expected)

        def record(name, check, _privacy, _aliases):
            return {"status": "passed", "module": name, "check": check.__name__}

        with (
            patch.dict(main.__globals__, {"_evaluate": record}),
            patch.object(sys, "addaudithook"),
            contextlib.redirect_stdout(io.StringIO()) as result,
        ):
            self.assertEqual(main(), 0)
        report = json.loads(result.getvalue())
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["products"], {
            product: {"status": "passed", "module": name, "check": check.__name__}
            for product, (name, check) in expected.items()
        })

    def test_privacy_probe_refuses_incomplete_or_replaced_product_registrations(self):
        probe = runpy.run_path(str(_PROBES / "check_privacy.py"))
        main = probe["main"]
        products = probe["_PRODUCTS"]
        missing = {name: value for name, value in products.items() if name != "qa"}
        for label, invalid in (
            ("empty", {}),
            ("missing", missing),
            ("unknown", {**missing, "other": products["qa"]}),
            ("extra", {**products, "other": products["qa"]}),
            ("wrong_module", {**products, "qa": ("sys", probe["_qa"])}),
            ("wrong_check", {**products, "qa": ("qasensei_v2.outbound_privacy", probe["_code"])}),
        ):
            evaluate = Mock(return_value={"status": "passed"})
            with (
                self.subTest(case=label),
                patch.dict(main.__globals__, {"_PRODUCTS": invalid, "_evaluate": evaluate}),
                patch.object(sys, "addaudithook"),
                contextlib.redirect_stdout(io.StringIO()) as result,
            ):
                self.assertEqual(main(), 1)
                evaluate.assert_not_called()
                self.assertEqual(json.loads(result.getvalue()), {
                    "version": 1, "products": {}, "status": "failed",
                    "reason": "invalid_product_registrations",
                })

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
        evaluate = probe["_evaluate"]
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

                def evaluate_fixture(_name, _check, privacy, aliases):
                    return evaluate("sys", check, privacy, aliases)

                with (
                    patch.dict(main.__globals__, {"_evaluate": evaluate_fixture}),
                    patch.object(sys, "addaudithook"),
                    contextlib.redirect_stdout(io.StringIO()) as result,
                ):
                    self.assertEqual(main(), expected_code)
                self.assertEqual(json.loads(result.getvalue())["status"], expected_status)
