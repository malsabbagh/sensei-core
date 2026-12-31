import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from sensei_core.cli import Parser
from sensei_core.config import resolve
from sensei_core.providers import Registry, RouteError, Selection, add_cli, resolve_route

ORIGIN = "https://fixture.invalid"
SETTINGS = {
    "provider": "fixture", "endpoint_ref": "private-endpoint",
    "credential_ref": "private-credential", "allow_network": True,
}
API_PROFILE = {
    "provider": "fixture", "model": "example", "model_id": "account-123/private-deployment",
    "mode": "api", "requires_network": True, "reasoning": ["low", "off"],
    "schemas": True, "tools": False, "limits": {"timeout_seconds": 30, "max_output_tokens": 80},
    "endpoint": {"ref": "private-endpoint", "url": ORIGIN + "/account-123/v1"},
}
CLI_PROFILE = {
    "provider": "fixture", "model": "example", "mode": "cli", "requires_network": False,
    "reasoning": [], "schemas": False, "tools": False, "limits": {"timeout_seconds": 10},
    "executable": "/fictional/account-123/fixture-runner",
}


def registry(*profiles):
    return Registry.from_document({"version": 1, "profiles": list(profiles)})


def selection(**fields):
    return Selection.from_document({"version": 1, "model": "example", "mode": "api", **fields})


def invoke(*arguments):
    parser = Parser()
    add_cli(parser.add_subparsers(required=True))
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        args = parser.parse_args(arguments)
        code = args.handler(args)
    return code, out.getvalue(), err.getvalue()


class RouteTests(unittest.TestCase):
    def test_normalized_native_fixture_families(self):
        # Adapt the resolved outputs, including nested/native reasoning, of the four
        # product formats. These fixtures do not exercise product selectors.
        code = {"provider": "fixture", "model": "example", "reasoning": "low"}
        manager = {**code, "provider_options": {"reasoning_effort": "low"}}
        qa = {"provider": "fixture", "model": "example", "reasoning_config": {"effort": "low"}}
        review = {"provider": "fixture", "model": "example", "reasoning_effort": "low"}
        equivalents = (
            (code, code["reasoning"]),
            (manager, manager["provider_options"]["reasoning_effort"]),
            (qa, qa["reasoning_config"]["effort"]),
            (review, review["reasoning_effort"]),
        )
        result = [
            resolve_route(
                registry(API_PROFILE), resolve(invocation={**SETTINGS, "provider": native["provider"]}),
                selection(model=native["model"], reasoning=effort, schemas=True),
                trusted_origins=(ORIGIN,), selection_source="native",
            ).explain()
            for native, effort in equivalents
        ]
        self.assertEqual(result, [result[0]] * 4)
        self.assertIn('"selection": ["native"]', json.dumps(result[0]))

    def test_capabilities_identity_and_policy(self):
        catalog = registry(API_PROFILE, CLI_PROFILE)
        plan = resolve(invocation=SETTINGS)
        for fields, origins, error in (
            ({}, (), "untrusted_origin"),
            ({}, "https://fixture.invalid.different", "invalid_policy"),
            ({"reasoning": "high"}, (ORIGIN,), "incompatible_capability"),
            ({"tools": True}, (ORIGIN,), "incompatible_capability"),
            ({"limits": {"timeout_seconds": 31}}, (ORIGIN,), "incompatible_capability"),
            ({"model": "unknown"}, (ORIGIN,), "unknown_profile"),
            ({"mode": "cli"}, (ORIGIN,), "incompatible_mode"),
        ):
            with self.subTest(fields=fields, error=error), self.assertRaisesRegex(RouteError, error):
                resolve_route(catalog, plan, selection(**fields), trusted_origins=origins)
        with self.assertRaisesRegex(RouteError, "network_restricted"):
            resolve_route(catalog, resolve(invocation={**SETTINGS, "allow_network": False}),
                          selection(), trusted_origins=(ORIGIN,))
        cli_plan = resolve(invocation={"provider": "fixture"})
        with self.assertRaisesRegex(RouteError, "untrusted_executable"):
            resolve_route(catalog, cli_plan, selection(mode="cli"))
        route = resolve_route(catalog, cli_plan, selection(mode="cli"),
                              trusted_executables=(CLI_PROFILE["executable"],))
        self.assertEqual(route.profile.executable, CLI_PROFILE["executable"])
        self.assertNotIn(CLI_PROFILE["executable"], json.dumps(route.explain()))

    def test_trusted_policy_normalizes_origins_and_requires_exact_executable_paths(self):
        catalog = registry(API_PROFILE, CLI_PROFILE)
        plan = resolve(invocation=SETTINGS)
        route = resolve_route(catalog, plan, selection(), trusted_origins=["HTTPS://FIXTURE.INVALID:443"])
        self.assertEqual(route.profile.endpoint_origin, ORIGIN)
        for policy in (
            {"trusted_origins": [ORIGIN, 1]},
            {"trusted_origins": [ORIGIN + "/path"]},
            {"trusted_origins": [ORIGIN + "?wrong"]},
            {"trusted_executables": [Path(CLI_PROFILE["executable"])]},
            {"trusted_executables": ["/fictional/../fixture-runner"]},
            {"trusted_executables": ["/fictional/./fixture-runner"]},
        ):
            with self.subTest(policy=policy), self.assertRaisesRegex(RouteError, "^invalid_policy$"):
                resolve_route(catalog, plan, selection(), **policy)

        inconsistent = replace(route.profile, endpoint_origin="https://unrelated.invalid")
        with self.assertRaisesRegex(RouteError, "^invalid_endpoint$"):
            resolve_route(Registry((inconsistent,)), plan, selection(),
                          trusted_origins=(ORIGIN, "https://unrelated.invalid"))

    def test_rejects_missing_executable_and_unsafe_origins(self):
        with self.assertRaisesRegex(RouteError, "missing_executable"):
            registry({k: v for k, v in CLI_PROFILE.items() if k != "executable"})
        for url in ("https://user:secret@fixture.invalid", "https://[::1]elsewhere/v1",
                    "https://fixture.invalid/v1?secret=123", "http://fixture.invalid"):
            with self.subTest(url=url), self.assertRaisesRegex(RouteError, "endpoint"):
                registry({**API_PROFILE, "endpoint": {"ref": "private-endpoint", "url": url}})

    def test_frozen_and_public(self):
        environment = {"SENSEI_CORE_SETTINGS": json.dumps(SETTINGS)}
        plan = resolve(environment=environment)
        profile = {**API_PROFILE, "limits": {"timeout_seconds": 12}}
        catalog = registry(profile)
        with patch("socket.socket", side_effect=AssertionError), \
                patch("subprocess.Popen", side_effect=AssertionError), \
                patch("shutil.which", side_effect=AssertionError):
            route = resolve_route(catalog, plan, selection(), trusted_origins=(ORIGIN,))
        environment.clear()
        profile["limits"]["timeout_seconds"] = 300
        with self.assertRaises(FrozenInstanceError):
            route.credential_ref = "anything"
        self.assertEqual(route.limits, (("timeout_seconds", 12),))
        public = json.dumps(route.explain())
        for private in ("account-123", ORIGIN, "private-endpoint", "private-credential"):
            self.assertNotIn(private, public)

    @unittest.skipUnless(os.name == "posix", "physical private directory edit")
    def test_cli_lists_explains_and_applies_only_previewed_new_selection(self):
        with TemporaryDirectory() as temporary, patch.dict(os.environ, clear=True):
            root = Path(temporary).resolve()
            source = root / "registry.json"
            source.write_text(json.dumps({"version": 1, "profiles": [API_PROFILE, CLI_PROFILE]}))
            target = root / "selection.json"
            flags = ("--registry", str(source), "--json")
            route_flags = (*flags, "--settings", json.dumps(SETTINGS),
                           "--trust-origin", ORIGIN, "--mode", "api", "--model", "example")
            code, stdout, stderr = invoke("models", "list", *flags)
            self.assertEqual((code, stderr), (0, ""))
            self.assertEqual(len(json.loads(stdout)["models"]), 2)
            code, stdout, stderr = invoke("models", "explain", *route_flags)
            self.assertEqual((code, stderr), (0, ""))
            explained = json.loads(stdout)
            command = ("models", "edit", *route_flags, "--target", str(target))
            code, stdout, stderr = invoke(*command)
            self.assertEqual((code, stderr, target.exists()), (0, "", False))
            preview = json.loads(stdout)
            self.assertEqual(preview["route"], explained)
            code, stdout, stderr = invoke(*command, "--reasoning", "low",
                                          "--apply", preview["preview_id"])
            self.assertEqual((code, stdout, json.loads(stderr)), (1, "", {"error": "preview_mismatch"}))
            self.assertFalse(target.exists())
            code, stdout, stderr = invoke(*command, "--apply", preview["preview_id"])
            self.assertEqual((code, stderr), (0, ""))
            self.assertEqual(json.loads(stdout)["status"], "created")
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(target.read_text()), selection().to_document())
            code, _, stderr = invoke(*command, "--apply", preview["preview_id"])
            self.assertEqual((code, json.loads(stderr)), (1, {"error": "target_exists"}))
            self.assertEqual(sorted(path.name for path in root.iterdir()),
                             ["registry.json", "selection.json"])


    @unittest.skipUnless(os.name == "posix", "physical private directory edit")
    def test_selection_preview_refuses_a_replaced_parent_directory(self):
        with TemporaryDirectory() as temporary, patch.dict(os.environ, clear=True):
            root = Path(temporary).resolve()
            source = root / "registry.json"
            source.write_text(json.dumps({"version": 1, "profiles": [API_PROFILE]}))
            parent = root / "private"
            parent.mkdir(mode=0o700)
            target = parent / "selection.json"
            command = ("models", "edit", "--registry", str(source), "--json",
                       "--settings", json.dumps(SETTINGS), "--trust-origin", ORIGIN,
                       "--mode", "api", "--model", "example", "--target", str(target))
            code, stdout, stderr = invoke(*command)
            self.assertEqual((code, stderr), (0, ""))
            first = json.loads(stdout)["preview_id"]
            archived = root / "previous"
            parent.rename(archived)
            parent.mkdir(mode=0o700)
            code, stdout, stderr = invoke(*command, "--apply", first)
            self.assertEqual((code, stdout, json.loads(stderr)), (1, "", {"error": "preview_mismatch"}))
            self.assertFalse(target.exists())
            self.assertFalse((archived / target.name).exists())
            code, stdout, stderr = invoke(*command)
            self.assertEqual((code, stderr), (0, ""))
            self.assertNotEqual(json.loads(stdout)["preview_id"], first)
