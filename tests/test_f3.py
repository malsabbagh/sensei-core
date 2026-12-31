import json
import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch

from sensei_core.config import ConfigError, resolve

FIXTURES = files("sensei_core.config").joinpath("fixtures")
CANARY = "synthetic-never-print"


class Settings(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.profile = self.base / CANARY / "profile.json"
        self.profile.parent.mkdir()
        self.project = self.base / "project.json"

    def write(self, path, **data):
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def cli(self, *args, environment=None):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "sensei_core", "config", "explain", "--json", *args],
            check=False,
            capture_output=True,
            text=True,
            cwd=self.base,
            timeout=10,
            env={
                **{k: v for k, v in os.environ.items() if k != "SENSEI_CORE_SETTINGS"},
                **(environment or {}),
            },
        )
        for canary in (CANARY, str(self.base)):
            self.assertNotIn(canary, result.stdout + result.stderr)
        return result

    def test_packaged_fixtures(self):
        plan = resolve(profile=FIXTURES / "profile.json")
        self.assertEqual(plan.read_roots, (FIXTURES / "src", FIXTURES / "tests"))
        self.assertEqual(plan.budget_units, 12)
        with self.assertRaisesRegex(ConfigError, "project_authority"):
            resolve(project=FIXTURES / "denied-project.json")

    def test_precedence_and_origins(self):
        self.write(self.profile, provider="first", state_root="local")
        self.write(self.project, state_root="relative")
        env = {"SENSEI_CORE_SETTINGS": '{"provider":"second","state_root":"env"}'}
        args = {
            "profile": self.profile,
            "project": self.project,
            "trust_project": True,
            "base": self.base,
        }
        self.assertEqual(resolve(profile=self.profile).state_root, self.profile.parent / "local")
        self.assertEqual(resolve(**args).state_root, self.base / "relative")
        plan = resolve(**args, environment=env, invocation={"provider": "third"})
        self.assertEqual((plan.provider, plan.state_root), ("third", self.base / "env"))
        self.assertEqual(plan.explain()["sources"]["provider"], ["invocation"])
        self.assertEqual(plan.explain()["sources"]["state_root"], ["environment"])

    def test_grants_are_intersections(self):
        self.write(
            self.profile,
            read_roots=["../src", "../tests"],
            budget_units=12,
            privacy="strict",
            allow_network=True,
        )
        self.write(
            self.project,
            read_roots=["src/lib", "unrelated"],
            budget_units=99,
            privacy="standard",
            allow_network=True,
        )
        native = {"budget_units": 5, "allow_network": False, "read_roots": ["src"]}
        plan = resolve(
            profile=self.profile,
            project=self.project,
            native=native,
            invocation={"budget_units": 9, "allow_network": True},
            base=self.base,
        )
        self.assertEqual(plan.read_roots, (self.base / "src/lib",))
        self.assertEqual(plan.budget_units, 5)
        self.assertEqual(plan.privacy, "strict")
        self.assertFalse(plan.allow_network)
        self.assertEqual(
            plan.explain()["sources"]["budget_units"],
            ["profile", "project", "invocation", "native"],
        )
        self.assertEqual(resolve(native=native, invocation={"read_roots": ["src2"]}).read_roots, ())
        self.assertEqual(resolve(native=native, invocation={"read_roots": []}).read_roots, ())

    def test_project_cannot_grant_or_route(self):
        self.write(self.project, read_roots=["."], budget_units=20, allow_network=True)
        for trusted in (True, False):
            plan = resolve(project=self.project, trust_project=trusted)
            self.assertEqual(plan.explain()["effective"], resolve().explain()["effective"])
            for key in ("provider", "endpoint_ref", "credential_ref"):
                with self.assertRaisesRegex(ConfigError, "project_authority"):
                    resolve(
                        project=self.write(self.project, **{key: "override"}), trust_project=trusted
                    )
            self.write(self.project, read_roots=["."], budget_units=20, allow_network=True)
        with self.assertRaisesRegex(ConfigError, "project_authority"):
            resolve(project=self.write(self.project, state_root="state"))

    def test_caps_do_not_opt_an_operator_in(self):
        caps = {"allow_network": True, "budget_units": 15, "read_roots": ["."]}
        self.write(self.project, **caps)
        defaults = resolve().explain()["effective"]
        for project in (None, self.project):
            self.assertEqual(resolve(project=project, native=caps).explain()["effective"], defaults)
        self.assertTrue(resolve(native=caps, invocation=caps).allow_network)

    def test_provider_binding(self):
        for key in ("endpoint_ref", "credential_ref"):
            with self.assertRaisesRegex(ConfigError, "provider_conflict"):
                resolve(
                    profile=self.write(self.profile, provider="p", **{key: "local"}),
                    invocation={"provider": "q"},
                )
            with self.assertRaisesRegex(ConfigError, "missing_provider"):
                resolve(invocation={key: "orphan"})
            with self.assertRaisesRegex(ConfigError, "missing_provider"):
                resolve(
                    profile=self.write(self.profile, **{key: CANARY}),
                    invocation={"provider": "late"},
                )

    def test_credentials_follow_only_an_explicit_destination(self):
        changed = {"endpoint_ref": CANARY}
        for original in ({}, {"endpoint_ref": "old"}):
            self.write(self.profile, provider="fixture", credential_ref="demo", **original)
            with self.assertRaisesRegex(ConfigError, "endpoint_conflict"):
                resolve(profile=self.profile, invocation=changed)
            result = self.cli(
                "--profile",
                self.profile,
                environment={"SENSEI_CORE_SETTINGS": json.dumps(changed)},
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stderr), {"error": "endpoint_conflict"})
            rebound = resolve(
                profile=self.profile, invocation={**changed, "credential_ref": "replacement"}
            )
            self.assertEqual(rebound.credential_ref, "replacement")
            self.assertEqual(rebound.explain()["sources"]["credential_ref"], ["invocation"])
            self.assertNotEqual(
                rebound.explain()["digest"], resolve(profile=self.profile).explain()["digest"]
            )
        same = resolve(profile=self.profile, invocation={"endpoint_ref": "old"})
        self.assertEqual(same.credential_ref, "demo")

    def test_project_scope_intersects_physical_directories(self):
        allowed = self.base / "allowed"
        allowed.mkdir()
        other = self.base / "other"
        other.mkdir()
        (allowed / "alias").symlink_to(other, target_is_directory=True)
        self.write(self.profile, read_roots=["../allowed"])
        self.write(self.project, read_roots=["allowed/alias", "allowed/child"])
        plan = resolve(profile=self.profile, project=self.project, base=other)
        self.assertEqual(plan.read_roots, (allowed / "child",))

    def test_duplicate_cli_sources_cannot_drop_a_restriction(self):
        for option in ("--settings", "--profile", "--project"):
            first = '{"allow_network":false}' if option == "--settings" else CANARY
            result = self.cli(option, first, option, '{"allow_network":true}')
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("allow_network", result.stderr)

    def test_validation_precedes_effects(self):
        invalid = [
            {"unknown": CANARY},
            {"state_root": ""},
            {"read_roots": [" "]},
            {"read_roots": ["."] * 65},
            {"read_roots": "."},
            {"budget_units": -1},
            {"budget_units": True},
            {"budget_units": 1.5},
            {"allow_network": 1},
            {"privacy": "off"},
            {"provider": "path/with/slashes"},
            {"credential_ref": "inline:value"},
            {"state_root": "\udfff"},
            None,
        ]
        with patch("socket.socket") as network, patch("os.mkdir") as writes:
            for settings in invalid:
                with self.subTest(settings=settings), self.assertRaises(ConfigError):
                    resolve(environment={"SENSEI_CORE_SETTINGS": json.dumps(settings)})
            for raw in ('{"privacy":"strict","privacy":"standard"}', "[", " " * 65537):
                with self.assertRaises(ConfigError):
                    resolve(environment={"SENSEI_CORE_SETTINGS": raw})
            with self.assertRaises(ConfigError):
                resolve(profile="")
            network.assert_not_called()
            writes.assert_not_called()

    def test_new_plans_leave_admitted_settings_alone(self):
        self.write(self.profile, budget_units=5)
        old = resolve(profile=self.profile)
        before = old.explain()
        self.write(self.profile, budget_units=2)
        self.assertNotEqual(before["digest"], resolve(profile=self.profile).explain()["digest"])
        self.assertEqual(old.explain(), before)
        with self.assertRaises(FrozenInstanceError):
            old.provider = "replacement"
        self.assertEqual(
            resolve(invocation={"read_roots": ["b", "a", "a/c"]}).explain(),
            resolve(invocation={"read_roots": ["a", "b"]}).explain(),
        )

    def test_cli_and_redacted_fingerprint(self):
        self.write(self.profile, state_root="internal", provider=CANARY)
        env = {
            "SENSEI_CORE_SETTINGS": json.dumps(
                {"endpoint_ref": CANARY, "credential_ref": CANARY, "budget_units": 5}
            ),
            "UNRELATED_SECRET": CANARY,
        }
        args = {"profile": self.profile, "environment": env, "invocation": {"budget_units": 1}}
        with self.assertNoLogs():
            plan = resolve(**args)
        self.assertNotIn(CANARY, repr(plan))
        result = self.cli(
            "--profile", self.profile, "--settings", '{"budget_units":1}', environment=env
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), plan.explain())
        env["UNRELATED_SECRET"] = "rotated"
        self.assertEqual(resolve(**args).explain(), plan.explain())
        fingerprint = self.base / "fingerprint.json"
        fingerprint.write_text(json.dumps(plan.explain()), encoding="utf-8")
        self.assertNotIn(CANARY, fingerprint.read_text(encoding="utf-8"))
        self.assertFalse(plan.state_root.exists())

    def test_safe_failures(self):
        for result in (
            self.cli("--profile", self.profile),
            self.cli("--settings", CANARY),
            self.cli("--settings", "null"),
            self.cli(environment={"SENSEI_CORE_SETTINGS": '{"' + CANARY + '":true}'}),
        ):
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("error", json.loads(result.stderr))
