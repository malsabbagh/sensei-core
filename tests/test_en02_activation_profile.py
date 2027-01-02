"""Tests for EN-02: Local activation profile resolution and stricter operator limits."""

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
    PRODUCTS,
    ActivationError,
    ActivationRequest,
    load_example_profile,
    resolve_activation,
)

CANARY = "synthetic-en02-never-leak"


class En02ActivationProfileTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="sensei-en02-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.profile_dir = self.base / CANARY
        self.profile_dir.mkdir()
        self.profile_path = self.profile_dir / "activation.json"

    def write_profile(self, data: dict | str, path: Path | None = None) -> Path:
        target = path or self.profile_path
        if isinstance(data, str):
            target.write_text(data, encoding="utf-8")
        else:
            target.write_text(json.dumps(data), encoding="utf-8")
        return target

    def run_cli(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        repo_root = Path(__file__).resolve().parents[1]
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("SENSEI_CORE_SETTINGS", "SENSEI_DIR")
        }
        clean_env["PYTHONPATH"] = str(repo_root / "src")
        if env:
            clean_env.update(env)
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "sensei_core", "activation", "resolve", *args],
            check=False,
            capture_output=True,
            text=True,
            cwd=self.base,
            env=clean_env,
            timeout=15,
        )
        self.assertNotIn(CANARY, proc.stdout + proc.stderr)
        self.assertNotIn(str(self.base), proc.stdout + proc.stderr)
        return proc

    def test_precedence_for_all_four_products_and_sibling_isolation(self):
        mixed = load_example_profile("mixed")
        self.write_profile(mixed)
        workflow_pairs = {
            "manager-sensei": ("initiative", "backlog"),
            "code-sensei": ("staged", "direct-edit"),
            "review-sensei": ("architecture-audit", "pr-review"),
            "qa-sensei": ("retry-impact", "smoke"),
        }
        for product, (active_wf, sibling_wf) in workflow_pairs.items():
            with self.subTest(product=product):
                # Unchanged standalone (no profile, no flag)
                unchanged = resolve_activation(ActivationRequest(product=product, workflow=active_wf))
                self.assertEqual(unchanged.effective_mode, "standalone")
                self.assertEqual(dict(unchanged.origins)["mode"], ("default",))

                # Activated workflow via profile
                activated = resolve_activation(
                    ActivationRequest(
                        product=product, workflow=active_wf, profile_path=self.profile_path
                    )
                )
                self.assertEqual(activated.effective_mode, "preview")
                self.assertEqual(dict(activated.origins)["mode"], ("profile.workflow",))

                # Sibling workflow remains standalone
                sibling = resolve_activation(
                    ActivationRequest(
                        product=product, workflow=sibling_wf, profile_path=self.profile_path
                    )
                )
                self.assertEqual(sibling.effective_mode, "standalone")
                self.assertEqual(dict(sibling.origins)["mode"], ("profile.defaults",))

                # Explicit invocation override takes highest specificity
                inv = resolve_activation(
                    ActivationRequest(
                        product=product,
                        workflow=active_wf,
                        profile_path=self.profile_path,
                        requested_mode="enabled",
                    )
                )
                self.assertEqual(inv.effective_mode, "enabled")
                self.assertEqual(dict(inv.origins)["mode"], ("invocation",))

    def test_packaged_minimal_profiles_validate_for_all_products(self):
        for product in PRODUCTS:
            doc = load_example_profile(product)
            res = resolve_activation(
                ActivationRequest(product=product, workflow="unrelated", profile_document=doc)
            )
            self.assertEqual(res.effective_mode, "standalone")
            self.assertEqual(res.limits.privacy, "strict")
            self.assertEqual(res.limits.budget_units, 0)
            self.assertFalse(res.limits.allow_network)

    def test_non_overridable_choice_is_refused(self):
        doc = {
            "schema": "sensei.activation/1",
            "defaults": {"mode": "standalone", "overridable": []},
            "products": {"code-sensei": {"mode": "preview"}},
        }
        with self.assertRaisesRegex(ActivationError, "^non_overridable_choice$"):
            resolve_activation(
                ActivationRequest(product="code-sensei", workflow="staged", profile_document=doc)
            )

        locked = {
            "schema": "sensei.activation/1",
            "defaults": {"mode": "preview", "overridable": []},
        }
        with self.assertRaisesRegex(ActivationError, "^non_overridable_choice$"):
            resolve_activation(
                ActivationRequest(
                    product="code-sensei",
                    workflow="staged",
                    profile_document=locked,
                    requested_mode="enabled",
                )
            )

    def test_ceilings_intersect_and_widening_or_downgrade_refused(self):
        allowed_dir = self.base / "repo"
        sub_dir = allowed_dir / "pkg"
        other_dir = self.base / "other"
        sub_dir.mkdir(parents=True)
        other_dir.mkdir()
        # Symlink inside allowed_dir pointing outside must be caught by physical resolve!
        (allowed_dir / "escape").symlink_to(other_dir, target_is_directory=True)

        base_profile = {
            "schema": "sensei.activation/1",
            "defaults": {
                "mode": "preview",
                "limits": {
                    "allow_network": True,
                    "budget_units": 10,
                    "privacy": "strict",
                    "read_roots": [str(allowed_dir)],
                    "allowed_routes": ["offline", "api"],
                    "cache_enabled": True,
                    "max_cache_bytes": 1048576,
                    "max_cache_age_seconds": 3600,
                },
                "required_protections": ["privacy_boundary"],
            },
            "products": {
                "code-sensei": {
                    "limits": {"budget_units": 8, "read_roots": [str(sub_dir)]},
                    "required_protections": ["grant_verification"],
                }
            },
        }

        # Valid narrowing across invocation, project, and native layers.
        narrowed = resolve_activation(
            ActivationRequest(
                product="code-sensei",
                workflow="staged",
                profile_document=base_profile,
                invocation_limits={"budget_units": 6, "allowed_routes": ["offline"]},
                project_restrictions={
                    "mode": "preview",
                    "limits": {"budget_units": 4, "allow_network": False},
                    "required_protections": ["no_external_write"],
                },
                native_limits={
                    "limits": {"budget_units": 3, "max_cache_bytes": 65536},
                    "required_protections": ["final_sink_check"],
                },
                base=self.base,
            )
        )
        self.assertEqual(narrowed.limits.budget_units, 3)
        self.assertFalse(narrowed.limits.allow_network)
        self.assertEqual(narrowed.limits.privacy, "strict")
        self.assertEqual(narrowed.limits.read_roots, (sub_dir,))
        self.assertEqual(narrowed.limits.allowed_routes, ("offline",))
        self.assertEqual(
            narrowed.limits.required_protections,
            ("final_sink_check", "grant_verification", "no_external_write", "privacy_boundary"),
        )
        self.assertEqual(
            dict(narrowed.origins)["budget_units"],
            ("profile.defaults", "profile.product", "invocation", "project", "native"),
        )

        # Refusal cases: every widening / downgrade attempt must be rejected.
        refusal_cases = [
            ("budget_widening_refused", {"invocation_limits": {"budget_units": 9}}),
            ("privacy_downgrade_refused", {"invocation_limits": {"privacy": "standard"}}),
            ("route_widening_refused", {"invocation_limits": {"allowed_routes": ["offline", "native_cli"]}}),
            ("path_widening_refused", {"invocation_limits": {"read_roots": [str(other_dir)]}}),
            ("path_widening_refused", {"invocation_limits": {"read_roots": [str(allowed_dir / "escape")]}}),
            ("cache_widening_refused", {"invocation_limits": {"max_cache_bytes": 2097152}}),
            ("project_authority", {"project_restrictions": {"mode": "enabled"}}),
            ("project_authority", {"project_restrictions": {"references": {"x": "y"}}}),
            ("budget_widening_refused", {"project_restrictions": {"limits": {"budget_units": 99}}}),
            ("network_widening_refused", {"invocation_limits": {"allow_network": False}, "project_restrictions": {"limits": {"allow_network": True}}}),
        ]
        for expected_reason, overrides in refusal_cases:
            with self.subTest(expected_reason=expected_reason, overrides=overrides):
                with self.assertRaisesRegex(ActivationError, f"^{expected_reason}$"):
                    resolve_activation(
                        ActivationRequest(
                            product="code-sensei",
                            workflow="staged",
                            profile_document=base_profile,
                            base=self.base,
                            **overrides,
                        )
                    )

        # RS-0ADA5A & RS-43DA77: Project/native layers can validly narrow trusted ceilings (routes,
        # network, read_roots), and omitting cache_enabled in native_limits preserves profile caching.
        narrow_trusted = resolve_activation(
            ActivationRequest(
                product="code-sensei",
                workflow="staged",
                profile_document=base_profile,
                project_restrictions={
                    "limits": {
                        "allowed_routes": ["offline"],
                        "allow_network": False,
                    }
                },
                native_limits={
                    "limits": {
                        "read_roots": [str(sub_dir)],
                    }
                },
                base=self.base,
            )
        )
        self.assertEqual(narrow_trusted.limits.allowed_routes, ("offline",))
        self.assertFalse(narrow_trusted.limits.allow_network)
        self.assertEqual(narrow_trusted.limits.read_roots, (sub_dir,))
        self.assertTrue(narrow_trusted.limits.cache_enabled)

        # RS-546C24: Project cannot mutate mode when operator profile pins `overridable: []`.
        locked_profile = {
            "schema": "sensei.activation/1",
            "defaults": {"mode": "preview", "overridable": []},
        }
        with self.assertRaisesRegex(ActivationError, "^non_overridable_choice$"):
            resolve_activation(
                ActivationRequest(
                    product="code-sensei",
                    workflow="staged",
                    profile_document=locked_profile,
                    project_restrictions={"mode": "standalone"},
                    base=self.base,
                )
            )

        # RS-769DE0 & RS-C9A8D8: Untrusted project_restrictions cannot downgrade an admitted enabled job.
        for proj_mode in ("preview", "standalone"):
            with self.subTest(admitted_downgrade_via_project=proj_mode):
                refused = resolve_activation(
                    ActivationRequest(
                        product="code-sensei",
                        workflow="staged",
                        profile_document=base_profile,
                        requested_mode="enabled",
                        admitted_mode="enabled",
                        project_restrictions={"mode": proj_mode},
                        base=self.base,
                    )
                )
                self.assertEqual(refused.status, "refused")
                self.assertEqual(refused.reason_code, "admitted_downgrade_forbidden")
                self.assertEqual(refused.exit_code, 1)
                self.assertEqual(refused.requested_mode, "enabled")
                self.assertFalse(refused.allowed_effects.import_core)

        # RS-9A9576 / RS-945203: Untrusted project/native layers cannot widen cache retention when
        # caching is disabled, and when caching IS enabled without explicit retention keys the
        # ceiling pins to the default so untrusted layers can only strictly narrow it.
        offline_profile = {
            "schema": "sensei.activation/1",
            "defaults": {"mode": "preview"},
        }
        for key, value in (("max_cache_bytes", 1024), ("max_cache_age_seconds", 60)):
            with self.subTest(untrusted_cache_retention=key):
                with self.assertRaisesRegex(ActivationError, "^cache_widening_refused$"):
                    resolve_activation(
                        ActivationRequest(
                            product="code-sensei",
                            workflow="staged",
                            profile_document=offline_profile,
                            project_restrictions={"limits": {key: value}},
                            base=self.base,
                        )
                    )

        # RS-A00703 / RS-A0E19D: Explicit zero retention from project is preserved (never overwritten to 8 MiB).
        zero_ret = resolve_activation(
            ActivationRequest(
                product="code-sensei",
                workflow="staged",
                profile_document=offline_profile,
                project_restrictions={"limits": {"max_cache_bytes": 0, "max_cache_age_seconds": 0}},
                base=self.base,
            )
        )
        self.assertEqual(zero_ret.limits.max_cache_bytes, 0)
        self.assertEqual(zero_ret.limits.max_cache_age_seconds, 0)
        self.assertEqual(dict(zero_ret.origins)["max_cache_bytes"], ("project",))

        cache_on_default_retention = {
            "schema": "sensei.activation/1",
            "defaults": {"mode": "preview", "limits": {"cache_enabled": True}},
        }
        narrowed_ret = resolve_activation(
            ActivationRequest(
                product="code-sensei",
                workflow="staged",
                profile_document=cache_on_default_retention,
                project_restrictions={"limits": {"max_cache_bytes": 1048576, "max_cache_age_seconds": 300}},
                base=self.base,
            )
        )
        self.assertEqual(narrowed_ret.limits.max_cache_bytes, 1048576)
        self.assertEqual(narrowed_ret.limits.max_cache_age_seconds, 300)
        self.assertEqual(dict(narrowed_ret.origins)["max_cache_bytes"], ("default", "project"))
        with self.assertRaisesRegex(ActivationError, "^cache_widening_refused$"):
            resolve_activation(
                ActivationRequest(
                    product="code-sensei",
                    workflow="staged",
                    profile_document=cache_on_default_retention,
                    project_restrictions={"limits": {"max_cache_bytes": 65536}},
                    native_limits={"limits": {"max_cache_bytes": 131072}},
                    base=self.base,
                )
            )

        # RS-9F0D0E: Conflicting reference aliases across layers raise ambiguous_alias.
        (self.profile_dir / "a.json").write_text("{}", encoding="utf-8")
        (self.profile_dir / "b.json").write_text("{}", encoding="utf-8")
        conflict_profile = {
            "schema": "sensei.activation/1",
            "defaults": {"mode": "preview"},
            "references": {"policy_ref": "a.json"},
            "products": {"code-sensei": {"references": {"policy_ref": "b.json"}}},
        }
        with self.assertRaisesRegex(ActivationError, "^ambiguous_alias$"):
            resolve_activation(
                ActivationRequest(
                    product="code-sensei",
                    workflow="staged",
                    profile_document=conflict_profile,
                    base=self.profile_dir,
                )
            )

    def test_malformed_duplicate_unknown_and_untrusted_references_rejected_without_side_effects(self):
        outside = self.base / "outside.json"
        outside.write_text("{}", encoding="utf-8")
        sym = self.profile_dir / "link.json"
        sym.symlink_to(outside)

        raw_bad_cases = [
            ('{"schema":"sensei.activation/1","defaults":{"mode":"preview","mode":"standalone"}}', "duplicate_key"),
            ('{"schema":"sensei.activation/9","defaults":{"mode":"preview"}}', "unsupported_schema"),
            ('{"schema":"sensei.activation/1","defaults":{"mode":"preview"},"unknown":1}', "unknown_field"),
            ('{"schema":"sensei.activation/1","defaults":{"mode":"bogus"}}', "invalid_mode"),
            ('{"schema":"sensei.activation/1","defaults":{"mode":"preview"},"token":"' + CANARY + '"}', "credential_field_forbidden"),
            ('{"schema":"sensei.activation/1","defaults":{"mode":"preview"},"references":{"p":"../outside.json"}}', "invalid_reference"),
            ('{"schema":"sensei.activation/1","defaults":{"mode":"preview"},"references":{"p":"link.json"}}', "invalid_reference"),
            ('{"schema":"sensei.activation/1","defaults":{"mode":"preview"},"references":{"p":"/etc/passwd"}}', "invalid_reference"),
            ('{"schema":"sensei.activation/1","defaults":{"mode":"preview"},"references":{"p":"~/secret"}}', "invalid_reference"),
            ('{"schema":"sensei.activation/1","defaults":{"mode":"preview","limits":{"budget_units":1.5}}}', "invalid_profile"),
            ('\ufeff{"schema":"sensei.activation/1","defaults":{"mode":"preview"}}', "invalid_profile"),
            (" " * 65537, "invalid_profile"),
        ]
        with patch("socket.socket") as sock, patch("os.mkdir") as mkdir:
            for raw, expected in raw_bad_cases:
                with self.subTest(expected=expected):
                    p = self.write_profile(raw)
                    with self.assertRaisesRegex(ActivationError, f"^{expected}$"):
                        resolve_activation(
                            ActivationRequest(product="code-sensei", workflow="staged", profile_path=p)
                        )
            sock.assert_not_called()
            mkdir.assert_not_called()

    def test_trusted_relative_reference_resolves_against_profile_origin(self):
        policy_file = self.profile_dir / "policies" / "default.json"
        policy_file.parent.mkdir()
        policy_file.write_text("{}", encoding="utf-8")
        self.write_profile({
            "schema": "sensei.activation/1",
            "defaults": {"mode": "preview"},
            "references": {"policy_ref": "policies/default.json"},
        })
        res = resolve_activation(
            ActivationRequest(
                product="review-sensei",
                workflow="architecture-audit",
                profile_path=self.profile_path,
            )
        )
        self.assertEqual(dict(res.resolved_references)["policy_ref"], policy_file)
        # Public dict never exposes the raw resolved path or canary!
        public = json.dumps(res.public_dict())
        self.assertNotIn(CANARY, public)
        self.assertNotIn(str(self.base), public)
        self.assertEqual(res.public_dict()["references_count"], 1)

    def test_cli_library_parity_and_env_isolation(self):
        self.write_profile(load_example_profile("mixed"))
        # Setting SENSEI_CORE_SETTINGS and SENSEI_DIR must NOT affect activation resolution.
        env = {
            "SENSEI_CORE_SETTINGS": '{"allow_network":true,"budget_units":999}',
            "SENSEI_DIR": str(self.base / "ws"),
        }
        proc = self.run_cli(
            "--product", "code-sensei",
            "--workflow", "staged",
            "--core-profile", str(self.profile_path),
            "--json",
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cli_doc = json.loads(proc.stdout)
        lib_doc = resolve_activation(
            ActivationRequest(
                product="code-sensei", workflow="staged", profile_path=self.profile_path
            )
        ).public_dict()
        self.assertEqual(cli_doc, lib_doc)
        self.assertEqual(cli_doc["effective_limits"]["budget_units"], 0)
        self.assertFalse(cli_doc["effective_limits"]["allow_network"])

        # Duplicate CLI switches exit 2 without echoing canary.
        dup = self.run_cli(
            "--product", "code-sensei",
            "--workflow", "staged",
            "--core-mode", "preview",
            "--core-mode", "enabled",
            "--json",
        )
        self.assertEqual(dup.returncode, 2)


if __name__ == "__main__":
    unittest.main()
