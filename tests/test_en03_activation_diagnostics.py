"""Tests for EN-03: Workflow readiness & refusal diagnostics without opening credentials."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sensei_core.activation import (
    DIAGNOSTIC_SCHEMA,
    REASON_CATALOG,
    ActivationRequest,
    BuildDescriptor,
    describe_core_build,
    explain_activation,
    format_explanation_human,
    reason_table,
)

CANARY_SECRET = "sk-synthetic-canary-secret-998877"
CANARY_PATH = "private-canary-home-dir"


class En03ActivationDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="sensei-en03-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.secret_dir = self.base / CANARY_PATH
        self.secret_dir.mkdir()

    def _assert_paired_parity(self, doc: dict, human: str) -> None:
        self.assertEqual(doc["schema"], DIAGNOSTIC_SCHEMA)
        self.assertIs(doc["authorization_granted"], False)
        self.assertIs(doc["effects_occurred"], False)
        self.assertIn(f"schema: {doc['schema']}", human)
        self.assertIn(f"product: {doc['product']}", human)
        self.assertIn(f"workflow: {doc['workflow']}", human)
        self.assertIn(f"route_class: {doc['route_class']}", human)
        self.assertIn(
            f"mode: requested={doc['requested_mode']} effective={doc['effective_mode']}", human
        )
        self.assertIn(f"status: {doc['status']}", human)
        self.assertIn(f"reason_code: {doc['reason_code']}", human)
        self.assertIn(f"exit_code: {doc['exit_code']}", human)
        self.assertIn(f"coverage: {doc['coverage']}", human)
        self.assertIn(f"cache_decision: {doc['cache_decision']}", human)
        self.assertIn(f"budget_state: {doc['budget_state']}", human)
        self.assertIn(f"capability_digest: {doc['capability_digest'] or 'none'}", human)
        compat = doc["adapter_compatibility"]
        self.assertIn(
            f"adapter_compatibility: status={compat['status']} adapter={compat['adapter_kind']} "
            f"hooks_verified={str(compat['hooks_verified']).lower()} reason={compat['reason_code']}",
            human,
        )
        limits = doc["effective_limits"]
        self.assertIn(
            f"limits: allow_network={str(limits['allow_network']).lower()} "
            f"budget_units={limits['budget_units']} privacy={limits['privacy']} "
            f"read_roots={limits['read_roots_count']} "
            f"routes={','.join(limits['allowed_routes']) or 'none'} "
            f"cache_enabled={str(limits['cache_enabled']).lower()}",
            human,
        )
        self.assertIn("authorization_granted: false", human)
        self.assertIn("effects_occurred: false", human)
        self.assertIn(f"next_action: {doc['next_action']}", human)

    def test_paired_json_and_human_goldens_for_ready_and_all_refusal_families(self):
        live = describe_core_build()
        absent = BuildDescriptor("sensei-core", "", (), "", "absent", False)
        reader_only = BuildDescriptor(
            "sensei-core", live.version, ("envelope.v1", "knowledge.v1"), "a" * 64, "artifact_reader", True
        )
        wrong_build = BuildDescriptor(
            "sensei-core", live.version, live.capabilities, "0" * 64, "in_process", False
        )
        api_profile = {
            "schema": "sensei.activation/1",
            "defaults": {
                "mode": "enabled",
                "limits": {"allow_network": True, "budget_units": 0, "allowed_routes": ["offline", "api"]},
            },
        }

        cases = [
            (
                "standalone_default",
                ActivationRequest(product="code-sensei", workflow="staged", build=absent),
                "ready",
                0,
            ),
            (
                "preview_ready",
                ActivationRequest(
                    product="manager-sensei",
                    workflow="initiative",
                    requested_mode="preview",
                    required_capabilities=("knowledge.v1",),
                    optional_capabilities=("future.optional.v1",),
                    build=live,
                    grant_state="valid",
                    source_state="verified",
                    coverage="complete",
                ),
                "ready",
                0,
            ),
            (
                "enabled_ready",
                ActivationRequest(
                    product="review-sensei",
                    workflow="architecture-audit",
                    requested_mode="enabled",
                    required_capabilities=("knowledge.v1", "privacy.boundary.v1"),
                    build=live,
                    grant_state="valid",
                    source_state="verified",
                    coverage="complete",
                    cache_decision="warm",
                ),
                "ready",
                0,
            ),
            (
                "core_absent",
                ActivationRequest(
                    product="qa-sensei", workflow="retry-impact", requested_mode="enabled", build=absent
                ),
                "hold",
                1,
            ),
            (
                "adapter_missing",
                ActivationRequest(
                    product="review-sensei",
                    workflow="architecture-audit",
                    requested_mode="enabled",
                    build=reader_only,
                    require_in_process=True,
                ),
                "hold",
                1,
            ),
            (
                "incompatible_build",
                ActivationRequest(
                    product="code-sensei",
                    workflow="staged",
                    requested_mode="enabled",
                    build=wrong_build,
                    expected_capability_digest=live.capability_digest,
                ),
                "hold",
                1,
            ),
            (
                "unsupported_capability",
                ActivationRequest(
                    product="code-sensei",
                    workflow="staged",
                    requested_mode="enabled",
                    required_capabilities=("unknown.feature.v9",),
                    build=live,
                ),
                "hold",
                1,
            ),
            (
                "revoked_grant",
                ActivationRequest(
                    product="manager-sensei",
                    workflow="initiative",
                    requested_mode="enabled",
                    build=live,
                    grant_state="revoked",
                ),
                "hold",
                1,
            ),
            (
                "stale_source",
                ActivationRequest(
                    product="qa-sensei",
                    workflow="retry-impact",
                    requested_mode="enabled",
                    build=live,
                    source_state="stale",
                ),
                "hold",
                1,
            ),
            (
                "incomplete_coverage",
                ActivationRequest(
                    product="review-sensei",
                    workflow="architecture-audit",
                    requested_mode="enabled",
                    build=live,
                    coverage="incomplete",
                ),
                "hold",
                1,
            ),
            (
                "insufficient_budget",
                ActivationRequest(
                    product="code-sensei",
                    workflow="staged",
                    route_class="api",
                    profile_document=api_profile,
                    build=live,
                    destination_state="verified",
                ),
                "hold",
                1,
            ),
            (
                "unverified_destination",
                ActivationRequest(
                    product="code-sensei",
                    workflow="staged",
                    route_class="api",
                    profile_document=api_profile,
                    build=live,
                    destination_state="unverified",
                ),
                "hold",
                1,
            ),
        ]

        for expected_reason, req, expected_status, expected_exit in cases:
            with self.subTest(reason=expected_reason):
                doc = explain_activation(req)
                human = format_explanation_human(doc)
                self._assert_paired_parity(doc, human)
                self.assertEqual(doc["reason_code"], expected_reason)
                self.assertEqual(doc["status"], expected_status)
                self.assertEqual(doc["exit_code"], expected_exit)
                if expected_reason == "preview_ready":
                    self.assertEqual(doc["capabilities"]["knowledge.v1"], "locally_verified")
                    self.assertEqual(doc["capabilities"]["future.optional.v1"], "unverified")
                if expected_reason == "unsupported_capability":
                    self.assertEqual(doc["capabilities"]["unknown.feature.v9"], "refused")

    def test_zero_side_effects_and_zero_credential_or_network_access_during_explain(self):
        profile = self.secret_dir / "profile.json"
        profile.write_text(
            json.dumps({
                "schema": "sensei.activation/1",
                "defaults": {"mode": "preview", "limits": {"read_roots": [str(self.secret_dir)]}},
            }),
            encoding="utf-8",
        )
        with (
            patch("socket.socket", side_effect=AssertionError("network called")) as sock,
            patch("subprocess.Popen", side_effect=AssertionError("tool executed")) as popen,
            patch("os.mkdir", side_effect=AssertionError("filesystem write")) as mkdir,
            patch("os.replace", side_effect=AssertionError("cache publish")) as replace,
            patch.dict(os.environ, {"OPENAI_API_KEY": CANARY_SECRET, "GH_TOKEN": CANARY_SECRET}),
        ):
            doc = explain_activation(
                ActivationRequest(
                    product="code-sensei",
                    workflow="staged",
                    profile_path=profile,
                )
            )
            human = format_explanation_human(doc)
            sock.assert_not_called()
            popen.assert_not_called()
            mkdir.assert_not_called()
            replace.assert_not_called()
        combined = json.dumps(doc) + "\n" + human
        self.assertNotIn(CANARY_SECRET, combined)
        self.assertNotIn(CANARY_PATH, combined)
        self.assertNotIn(str(self.base), combined)

    def test_redaction_holds_on_malformed_and_credential_error_paths(self):
        bad_profile = self.secret_dir / "bad.json"
        bad_profile.write_text(
            json.dumps({
                "schema": "sensei.activation/1",
                "defaults": {"mode": "preview"},
                "api_key": CANARY_SECRET,
            }),
            encoding="utf-8",
        )
        doc = explain_activation(
            ActivationRequest(
                product="review-sensei",
                workflow="architecture-audit",
                profile_path=bad_profile,
            )
        )
        human = format_explanation_human(doc)
        self.assertEqual(doc["reason_code"], "credential_field_forbidden")
        self.assertEqual(doc["exit_code"], 2)
        for text in (json.dumps(doc), human):
            self.assertNotIn(CANARY_SECRET, text)
            self.assertNotIn(CANARY_PATH, text)
            self.assertNotIn(str(self.base), text)

    def test_successful_explanation_cannot_authorize_later_changed_grant_or_destination(self):
        live = describe_core_build()
        profile = {
            "schema": "sensei.activation/1",
            "defaults": {
                "mode": "enabled",
                "limits": {"allow_network": True, "budget_units": 5, "allowed_routes": ["offline", "api"]},
            },
        }
        before = explain_activation(
            ActivationRequest(
                product="code-sensei",
                workflow="staged",
                route_class="api",
                profile_document=profile,
                build=live,
                grant_state="valid",
                destination_state="verified",
                budget_state="sufficient",
                coverage="complete",
            )
        )
        self.assertEqual((before["status"], before["authorization_granted"]), ("ready", False))

        # Revoking grant or changing destination afterward MUST still hold at recheck!
        after_revoke = explain_activation(
            ActivationRequest(
                product="code-sensei",
                workflow="staged",
                route_class="api",
                profile_document=profile,
                build=live,
                grant_state="revoked",
                destination_state="verified",
                budget_state="sufficient",
                coverage="complete",
            )
        )
        self.assertEqual((after_revoke["status"], after_revoke["reason_code"]), ("hold", "revoked_grant"))

        after_dest = explain_activation(
            ActivationRequest(
                product="code-sensei",
                workflow="staged",
                route_class="api",
                profile_document=profile,
                build=live,
                grant_state="valid",
                destination_state="unverified",
                budget_state="sufficient",
                coverage="complete",
            )
        )
        self.assertEqual(
            (after_dest["status"], after_dest["reason_code"]), ("hold", "unverified_destination")
        )

    def test_reason_table_and_cli_explain_json_and_human(self):
        table = reason_table()
        self.assertEqual({row["reason_code"] for row in table}, set(REASON_CATALOG.keys()))
        self.assertTrue(all(row["remediation"] for row in table))

        repo_root = Path(__file__).resolve().parents[1]
        env = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": str(repo_root / "src"),
            "SECRET_CANARY": CANARY_SECRET,
        }
        json_proc = subprocess.run(
            [
                sys.executable, "-B", "-m", "sensei_core",
                "activation", "explain",
                "--product", "code-sensei",
                "--workflow", "staged",
                "--core-mode", "preview",
                "--core-explain", "--json",
            ],
            check=False, capture_output=True, text=True, cwd=self.base, env=env, timeout=15,
        )
        human_proc = subprocess.run(
            [
                sys.executable, "-B", "-m", "sensei_core",
                "activation", "explain",
                "--product", "code-sensei",
                "--workflow", "staged",
                "--core-mode", "preview",
                "--core-explain",
            ],
            check=False, capture_output=True, text=True, cwd=self.base, env=env, timeout=15,
        )
        self.assertEqual((json_proc.returncode, human_proc.returncode), (0, 0))
        doc = json.loads(json_proc.stdout)
        self._assert_paired_parity(doc, human_proc.stdout)
        self.assertEqual(format_explanation_human(doc), human_proc.stdout)
        self.assertNotIn(CANARY_SECRET, json_proc.stdout + human_proc.stdout)


if __name__ == "__main__":
    unittest.main()
