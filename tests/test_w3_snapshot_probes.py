"""Regression checks for isolated W3 probe entry points and privacy evidence."""

import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
