"""Tests for EN-01: Activation contract (`sensei.activation/1`) and four-product conformance vectors."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import unittest
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch

from sensei_core import activation, config, contracts
from sensei_core.activation import (
    ACTIVATION_SCHEMA,
    CAPABILITY_HOOKS,
    CLI_FLAGS,
    CORE_CAPABILITIES,
    MIGRATION_TABLE,
    MODES,
    PRODUCT_EXIT_MAPPINGS,
    PRODUCTS,
    ActivationRequest,
    BuildDescriptor,
    check_compatibility,
    conformance_fixture_digests,
    describe_core_build,
    evaluate_vector_case,
    load_conformance_vectors,
    parse_activation_flags,
    resolve_activation,
    verify_conformance_vectors,
)


class En01ActivationContractTests(unittest.TestCase):
    def test_zero_product_imports_and_side_effect_free_import(self):
        forbidden = ("code_sensei", "manager_sensei", "review_sensei", "qa_sensei", "qasensei")
        for mod in forbidden:
            self.assertNotIn(mod, sys.modules)
        # Verify packaged resources exist and schema matches constant.
        schema_doc = json.loads(
            files("sensei_core.activation")
            .joinpath("activation-v1.schema.json")
            .read_text(encoding="utf-8")
        )
        self.assertEqual(schema_doc["properties"]["schema"]["const"], ACTIVATION_SCHEMA)

    def test_capability_declaration_and_same_version_wrong_build_detection(self):
        live = describe_core_build()
        self.assertEqual(live.distribution, "sensei-core")
        self.assertTrue(live.hooks_verified)
        self.assertEqual(live.adapter_kind, "in_process")
        self.assertEqual(len(live.capability_digest), 64)
        self.assertEqual(live.capabilities, CORE_CAPABILITIES)
        for cap in CORE_CAPABILITIES:
            self.assertIn(cap, CAPABILITY_HOOKS)

        # Compatible build passes with exact digest pin.
        ok = check_compatibility(
            ("activation.v1", "knowledge.managed_index.v1"),
            build=live,
            expected_capability_digest=live.capability_digest,
        )
        self.assertEqual((ok.status, ok.reason_code), ("compatible", "ok"))

        # Same version, wrong capability digest fails as incompatible_build.
        wrong_digest_build = BuildDescriptor(
            distribution=live.distribution,
            version=live.version,
            capabilities=live.capabilities,
            capability_digest="f" * 64,
            adapter_kind="in_process",
            hooks_verified=True,
        )
        bad = check_compatibility(
            ("activation.v1",),
            build=wrong_digest_build,
            expected_capability_digest=live.capability_digest,
        )
        self.assertEqual((bad.status, bad.reason_code), ("incompatible", "incompatible_build"))

        # Same version, missing hook verification fails as incompatible_build.
        unverified_hooks = BuildDescriptor(
            distribution=live.distribution,
            version=live.version,
            capabilities=live.capabilities,
            capability_digest=live.capability_digest,
            adapter_kind="in_process",
            hooks_verified=False,
        )
        bad_hooks = check_compatibility(("activation.v1",), build=unverified_hooks)
        self.assertEqual((bad_hooks.status, bad_hooks.reason_code), ("incompatible", "incompatible_build"))

        # Offline artifact reader is distinct from an in-process adapter.
        reader = BuildDescriptor(
            distribution="sensei-core",
            version=live.version,
            capabilities=("envelope.v1", "knowledge.v1"),
            capability_digest="a" * 64,
            adapter_kind="artifact_reader",
            hooks_verified=True,
        )
        missing_adapter = check_compatibility(
            ("knowledge.v1",), build=reader, require_in_process=True
        )
        self.assertEqual(
            (missing_adapter.status, missing_adapter.reason_code),
            ("incompatible", "adapter_missing"),
        )
        reader_allowed = check_compatibility(
            ("knowledge.v1",), build=reader, require_in_process=False
        )
        self.assertEqual((reader_allowed.status, reader_allowed.reason_code), ("compatible", "ok"))

        # Missing build reports core_absent.
        absent = check_compatibility(("activation.v1",), build=None)
        self.assertEqual((absent.status, absent.reason_code), ("absent", "core_absent"))

    def test_four_product_conformance_vectors_and_incompatible_fixture(self):
        vectors = load_conformance_vectors()
        self.assertEqual(set(vectors.keys()), {*PRODUCTS, "incompatible"})
        report = verify_conformance_vectors()
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["failed_cases"], 0)
        self.assertGreaterEqual(report["total_cases"], 40)

        digests = conformance_fixture_digests()
        self.assertEqual(digests["bundle"], report["digests"]["bundle"])
        for name in (*PRODUCTS, "incompatible"):
            self.assertEqual(len(digests[name]), 64)

        # Demonstrate that a deliberately incompatible fixture fails when expected to be ready.
        incompatible_case = copy.deepcopy(vectors["incompatible"]["cases"][0])
        incompatible_case["expected"] = {"status": "ready", "reason_code": "preview_ready"}
        failed = evaluate_vector_case(incompatible_case)
        self.assertFalse(failed["passed"])
        self.assertEqual(failed["observed"]["reason_code"], "unsupported_schema")
        self.assertIn("reason_code", failed["mismatches"])

    def test_cli_flag_contract_and_migration_table(self):
        self.assertEqual(CLI_FLAGS["profile"]["flag"], "--core-profile")
        self.assertEqual(CLI_FLAGS["mode"]["flag"], "--core-mode")
        self.assertEqual(CLI_FLAGS["mode"]["choices"], list(MODES))
        self.assertEqual(CLI_FLAGS["explain"]["flag"], "--core-explain")
        self.assertEqual(set(PRODUCT_EXIT_MAPPINGS.keys()), set(PRODUCTS))
        self.assertTrue(any("SENSEI_CORE_SETTINGS" in row["previous_surface"] for row in MIGRATION_TABLE))

        parsed, rest = parse_activation_flags([
            "--core-profile", "op.json", "--core-mode", "preview", "--core-explain", "--json", "subcmd"
        ])
        self.assertEqual(parsed, {
            "core_profile": "op.json",
            "core_mode": "preview",
            "core_explain": True,
            "json": True,
        })
        self.assertEqual(rest, ["--json", "subcmd"])

        # RS-88904C: `--` terminates activation flag parsing; trailing tokens remain verbatim.
        parsed_term, rest_term = parse_activation_flags([
            "--core-mode", "preview", "--", "--core-mode", "enabled", "pos"
        ])
        self.assertEqual(parsed_term["core_mode"], "preview")
        self.assertEqual(rest_term, ["--", "--core-mode", "enabled", "pos"])

        for bad_argv, expected_reason in (
            (["--core-mode", "preview", "--core-mode", "enabled"], "ambiguous_alias"),
            (["--core-profile", "a.json", "--core-profile", "b.json"], "ambiguous_alias"),
            (["--core-mode", "turbo"], "invalid_mode"),
            (["--core-unknown", "1"], "ambiguous_alias"),
            (["--core-profile", "   "], "invalid_profile"),
        ):
            with self.subTest(bad_argv=bad_argv), self.assertRaisesRegex(ValueError, f"^{expected_reason}$"):
                parse_activation_flags(bad_argv)

    def test_existing_v1_closed_contracts_and_settings_unchanged(self):
        # Closed v1 envelope vector still validates unchanged.
        raw_success = files("sensei_core.contracts").joinpath("vectors/success.json").read_bytes()
        self.assertEqual(contracts.validate(raw_success)["status"], "ok")
        # Existing F3 SENSEI_CORE_SETTINGS stays closed and rejects activation keys.
        with self.assertRaisesRegex(config.ConfigError, "unknown_setting"):
            config.resolve(environment={"SENSEI_CORE_SETTINGS": '{"schema":"sensei.activation/1"}'})
        # Existing F3 defaults remain offline, zero-budget, standard privacy.
        plan = config.resolve()
        self.assertEqual((plan.allow_network, plan.budget_units, plan.privacy), (False, 0, "standard"))

    def test_standalone_never_imports_or_probes_core_build(self):
        with patch.object(
            activation.profile,
            "describe_core_build",
            side_effect=AssertionError("Core build should not be probed in standalone mode"),
        ):
            res = resolve_activation(
                ActivationRequest(product="code-sensei", workflow="staged")
            )
        self.assertEqual(res.effective_mode, "standalone")
        self.assertEqual(res.status, "ready")
        self.assertFalse(res.allowed_effects.import_core)
        self.assertFalse(res.effects_occurred)

    def test_cli_capabilities_and_vectors_commands(self):
        repo_root = Path(__file__).resolve().parents[1]
        for subcmd in (("capabilities", "--json"), ("vectors", "--json")):
            proc = subprocess.run(
                [sys.executable, "-B", "-m", "sensei_core", "activation", *subcmd],
                check=False,
                capture_output=True,
                text=True,
                cwd=repo_root,
                env={"PYTHONPATH": str(repo_root / "src")},
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            if subcmd[0] == "capabilities":
                self.assertTrue(payload["build"]["hooks_verified"])
            else:
                self.assertTrue(payload["passed"])


if __name__ == "__main__":
    unittest.main()
