"""Offline task-local projections, corpus preservation, and safe CLI diagnostics."""

import io
import json
import pickle
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from sensei_core.cli import Parser
from sensei_core.privacy import (
    Finding,
    PrivacyError,
    PrivacySession,
    add_cli,
    cases,
    require_clean,
    validate_report,
)


class SegmentedInput(io.RawIOBase):
    """Deliberately split every multi-byte character and token."""

    def __init__(self, data):
        self.stream = io.BytesIO(data)

    def readable(self):
        return True

    def readinto(self, buffer):
        chunk = self.stream.read(min(len(buffer), 3))
        buffer[:len(chunk)] = chunk
        return len(chunk)


def run_cli(arguments, payload):
    parser = Parser(prog="sensei-core")
    add_cli(parser.add_subparsers(required=True))
    stdout, stderr = io.StringIO(), io.StringIO()
    with (
        io.TextIOWrapper(io.BufferedReader(SegmentedInput(payload))) as stdin,
        patch("sys.stdin", stdin),
        redirect_stderr(stderr),
        redirect_stdout(stdout),
    ):
        try:
            args = parser.parse_args(arguments)
            code = args.handler(args)
        except SystemExit as exc:
            code = exc.code
    return code, stdout.getvalue(), stderr.getvalue()


class ProjectionTests(unittest.TestCase):
    def test_only_active_issuer_can_recheck_projected_pseudonyms(self):
        original = {"email": "demo@example.org", "body": "Contact demo@example.org."}
        with PrivacySession() as task, PrivacySession() as other:
            packet = task.sanitize(original)
            self.assertNotEqual(packet["email"], original["email"])
            task.require_clean(packet)
            task.require_clean(json.loads(json.dumps(packet)))
            for checker in (other.require_clean, require_clean):
                with self.assertRaises(PrivacyError):
                    checker(packet)
            for bad in (
                original, {"body": packet["email"] + " demo@example.org"},
                {"body": packet["email"][:-2] + "2]"},
                {"full_name": packet["email"]}, {"body": "[SENSEI-MASK]"},
                {"password": packet["email"]}, {"email": packet["email"] + "!"},
            ):
                with self.assertRaises(PrivacyError):
                    task.require_clean(bad)
            with self.assertRaises(PrivacyError):
                task.require_clean(packet, native_action="block")
            with self.assertRaisesRegex(PrivacyError, "policy_changed"):
                task.require_clean(
                    packet, policy={"version": "sensei.privacy/1", "overrides": {"email": "block"}}
                )
        with self.assertRaisesRegex(PrivacyError, "^session_unavailable$"):
            task.require_clean(packet)
        with self.assertRaisesRegex(PrivacyError, "^session_unavailable$"), task:
            self.fail("closed sessions cannot reopen")
        with PrivacySession() as replacement, self.assertRaisesRegex(PrivacyError, "^clean_value_required$"):
            replacement.require_clean(packet)

    def test_baseline_and_challenge(self):
        for suite in ("baseline", "challenge"):
            for row in cases(suite=suite):
                with self.subTest(suite=suite, case=row["rationale"]), PrivacySession() as session:
                    packet = row["packet"]
                    original = json.dumps(packet, ensure_ascii=False)
                    report = session.scan(packet)
                    validate_report(report)
                    if row["expected"] == "block":
                        self.assertEqual(report["action"], "block")
                        with self.assertRaisesRegex(PrivacyError, "^policy_block$"):
                            session.sanitize(packet)
                        continue
                    clean = session.sanitize(packet)
                    encoded = json.dumps(clean, ensure_ascii=False)
                    self.assertEqual(json.dumps(packet, ensure_ascii=False), original)
                    for marker in row["markers"]:
                        self.assertNotIn(marker, encoded)
                    if row["expected"] == "continue":
                        self.assertEqual(report["action"], "continue")
                        self.assertEqual(clean, packet)
                    else:
                        self.assertNotEqual(clean, packet)

    def test_line_opening_team_greetings_preserve_group_addressees(self):
        for text in (
            "Dear Build Team,",
            "Hello, Platform Team!",
            "Hi Operations Team, we can start now.",
            "Status update:\r\n  Dear Release Team,",
            "\tBonjour, Engineering Team!",
        ):
            packet = {"text": text}
            with self.subTest(text=text), PrivacySession() as session:
                self.assertEqual(session.scan(packet)["action"], "continue")
                self.assertEqual(session.sanitize(packet), packet)
                session.require_clean(packet)

    def test_team_words_remain_sensitive_under_other_name_signals(self):
        for packet, marker in (
            ({"text": "Dear Casey Team,"}, "Casey Team"),
            ({"text": "Hola, Íria Team!"}, "Íria Team"),
            ({"text": "We wrote: Hello Support Team!"}, "Support Team"),
            ({"text": "A note arrived from Build Team,"}, "Build Team"),
            ({"text": "Hello Build Team?"}, "Build Team"),
            ({"text": "Contact: Release Team,"}, "Release Team"),
            ({"full_name": "Build Team"}, "Build Team"),
            ({"text": "Hello, Íria Mar-Verde!"}, "Íria Mar-Verde"),
        ):
            with self.subTest(packet=packet), PrivacySession() as session:
                self.assertIn("name", session.scan(packet)["categories"])
                self.assertNotIn(marker, json.dumps(session.sanitize(packet), ensure_ascii=False))
                with self.assertRaises(PrivacyError):
                    session.require_clean(packet)

    def test_team_greeting_keeps_independent_findings_and_denials(self):
        text = "Dear Security Team,\nPlease reply to test@example.org. Sent by Mira Kitewell."
        with PrivacySession() as session:
            self.assertEqual(session.scan(text)["categories"], ["email", "name"])
            result = session.sanitize(text)
            self.assertIn("Dear Security Team,", result)
            self.assertNotIn("test@example.org", result)
            self.assertNotIn("Mira Kitewell", result)
            with self.assertRaises(PrivacyError):
                session.require_clean("Dear Security Team,", native_action="block")
            with self.assertRaisesRegex(PrivacyError, "^policy_block$"):
                session.sanitize("Dear Security Team,\nRead .env")

        text = "Hi Support Team!"
        start = text.index("Support")
        with PrivacySession(recognizer=lambda value: (Finding("name", start, len(value) - 1),)) as session:
            self.assertIn("name", session.scan(text)["categories"])
            self.assertNotIn("Support Team", session.sanitize(text))

    def test_same_identity_across_text_structured_split_and_unicode(self):
        packet = {
            "mail": "Demo@Example.org",
            "split": {"email_local": "demo", "email_domain": "example.org"},
            "event": [
                {"text": "Hello, Éloïse Brumefable!"},
                {"full_name": "E\u0301loïse Brumefable"},
                {"log": "nom: Éloïse Brumefable"},
            ],
            "controls": [None, True, 12, 2.5, {"source": "demo.py"}],
        }
        with PrivacySession() as session:
            projected = session.sanitize(packet)
            self.assertEqual(projected, session.sanitize(packet))
        self.assertEqual(projected["mail"], projected["split"]["email_local"])
        label = projected["event"][1]["full_name"]
        self.assertIn(label, projected["event"][0]["text"])
        self.assertIn(label, projected["event"][2]["log"])
        self.assertEqual(projected["controls"], packet["controls"])

    def test_isolation_and_generated_label_collision(self):
        packet = {"email": "fictional@example.org"}
        with PrivacySession() as first, PrivacySession() as second:
            label = first.sanitize(packet)["email"]
            self.assertNotEqual(label, second.sanitize(packet)["email"])
            self.assertEqual(first.sanitize(label), "[SENSEI-MASK]")
            self.assertEqual(first.sanitize({"email": label})["email"], "[SENSEI-MASK]")
            self.assertEqual(first.sanitize(packet)["email"], label)
            with self.assertRaisesRegex(PrivacyError, "^projection_key_collision$"):
                first.sanitize({label: 1, "[SENSEI-MASK]": 2})
            with self.assertRaisesRegex(PrivacyError, "^session_serialization_unsupported$"):
                pickle.dumps(first)

        def try_other_thread():
            try:
                first.sanitize(packet)
            except PrivacyError as exc:
                observed.append(str(exc))
            with PrivacySession() as own:
                observed.append(own.sanitize(packet)["email"])

        observed = []
        with PrivacySession() as first:
            label = first.sanitize(packet)["email"]
            thread = threading.Thread(target=try_other_thread)
            thread.start()
            thread.join()
        self.assertEqual(observed[0], "session_unavailable")
        self.assertNotEqual(observed[1], label)
        self.assertEqual(first._aliases, {})
        with self.assertRaisesRegex(PrivacyError, "^session_unavailable$"):
            first.sanitize(packet)

    def test_whole_fields_stricter_findings_and_native_policy(self):
        original = {
            "nested": {"Password": {"custom": ["OpaqueCanary"]}},
            "address": 17,
            "other": {"full_name": "secret = 'inline Sensitive Words'"},
            "log": "password = 'secret span with spaces'\n  continuation",
        }
        with PrivacySession() as session:
            clean = session.sanitize(original)
            self.assertEqual(clean["nested"]["Password"], "[SENSEI-MASK]")
            self.assertEqual(clean["address"], "[SENSEI-MASK]")
            self.assertEqual(clean["other"]["full_name"], "[SENSEI-MASK]")
            self.assertEqual(clean["log"], "[SENSEI-MASK]")
            with self.assertRaisesRegex(PrivacyError, "^policy_block$"):
                session.sanitize({"address": {"private_key": "NestedKeyCanary"}})
            with self.assertRaisesRegex(PrivacyError, "^native_treatment_required$"):
                session.sanitize("safe", native_action="mask")
        policy = {"version": "sensei.privacy/1", "overrides": {"email": "block"}}
        with PrivacySession(policy=policy) as session:
            policy["overrides"].clear()
            with self.assertRaisesRegex(PrivacyError, "^policy_block$"):
                session.sanitize("private@example.org")

    def test_opaque_field_retains_nested_block_and_emits_no_partial_aliases(self):
        original = {
            "body": "first@example.org",
            "password": ["nested@example.org", {"artifact": "INTERNAL-OPS-0123"}],
        }
        with PrivacySession() as session:
            report = session.scan(original)
            self.assertEqual(report["action"], "block")
            self.assertEqual(report["categories"], ["email", "proprietary", "structured_secret"])
            with self.assertRaisesRegex(PrivacyError, "^policy_block$"):
                session.sanitize(original)
            self.assertEqual(session._aliases, {})
            self.assertEqual(original["password"][1]["artifact"], "INTERNAL-OPS-0123")

    def test_code_reference_exemption_and_overlapping_findings_are_independent(self):
        reference = "password = os.getenv('DEMO_PASSWORD')"
        with PrivacySession() as session:
            self.assertEqual(session.sanitize({"code": reference}), {"code": reference})
            self.assertEqual(session.sanitize({"snippet": reference}), {"snippet": "[SENSEI-MASK]"})
            self.assertEqual(session.sanitize({"code": [reference]}), {"code": ["[SENSEI-MASK]"]})

            assignment = "password = 'fixture@example.org'"
            self.assertEqual(session.scan(assignment)["categories"], ["email", "structured_secret"])
            self.assertEqual(session.sanitize(assignment), "[SENSEI-MASK]")
            overlap = assignment + " .env"
            report = session.scan(overlap)
            self.assertEqual(report["categories"], ["email", "restricted_path", "structured_secret"])
            self.assertEqual(report["action"], "block")
            with self.assertRaisesRegex(PrivacyError, "^policy_block$"):
                session.sanitize(overlap)

    def test_local_recognizer_failure_is_atomic(self):
        fail = True

        def recognizer(text):
            if text == "FailHere" and fail:
                raise ValueError("RawBackendCanary")
            if text == "ArbitraryName":
                return (Finding("name", 0, len(text)),)
            return ()

        packet = ["one@example.org", "ArbitraryName", "FailHere"]
        with PrivacySession(recognizer=recognizer, require_recognizer=True) as session:
            with self.assertRaisesRegex(PrivacyError, "^recognizer_failed$") as caught:
                session.sanitize(packet)
            self.assertIsNone(caught.exception.__context__)
            self.assertEqual(session._aliases, {})
            fail = False
            result = session.sanitize(packet)
            self.assertEqual(result, session.sanitize(packet))
            self.assertNotIn("ArbitraryName", result)
            self.assertTrue(result[0].endswith("-1]"))
        with self.assertRaisesRegex(PrivacyError, "^recognizer_unavailable$"):
            PrivacySession(require_recognizer=True)

    def test_invalid_and_uninspectable_inputs_fail_closed(self):
        bad_findings = (
            [Finding("unlisted", 0, 1)],
            [Finding("name", True, 2)],
            [Finding("name", 0, 100)],
            {"private": "BackendCanary"},
        )
        for invalid in bad_findings:
            with (
                PrivacySession(recognizer=lambda _, invalid=invalid: invalid) as session,
                self.assertRaisesRegex(PrivacyError, "^recognizer_invalid_output$"),
            ):
                session.sanitize("contains Canaries")
        loop = []
        loop.append(loop)
        for invalid in (
            loop, b"OpaqueCanary", {"password": b"OpaqueCanary"}, "\ud800", 2 ** 4096,
            {"email_local": "demo name", "email_domain": "example.org"},
            {"number": float("nan")}, {17: "not representable"},
        ):
            with (
                self.subTest(kind=type(invalid).__name__),
                PrivacySession() as session,
                self.assertRaises(PrivacyError),
            ):
                session.sanitize(invalid)
        require_clean({"path": "examples/action.py"})
        for invalid in ("private@example.org", "[SENSEI-MASK]", "demo/.git/info"):
            with self.assertRaisesRegex(PrivacyError, "^clean_value_required$"):
                require_clean(invalid)
        with self.assertRaisesRegex(PrivacyError, "^clean_value_required$"):
            require_clean("safe", native_action="block")


class PrivacyCliTests(unittest.TestCase):
    def test_scan_parity_and_sanitize_split_stdin(self):
        payload = {"log": "الحالة فراشة@example.org", "safe": [1, None, False]}
        blob = json.dumps(payload, ensure_ascii=False).encode()
        with PrivacySession() as session:
            expected = session.scan(payload)
        code, out, err = run_cli(["privacy", "scan", "--json"], blob)
        self.assertEqual((code, json.loads(out), err), (0, expected, ""))
        code, out, err = run_cli(["privacy", "sanitize"], blob)
        self.assertEqual((code, err), (0, ""))
        self.assertNotIn("example.org", out)
        self.assertEqual(json.loads(out)["safe"], payload["safe"])
        code, out, err = run_cli(
            ["privacy", "sanitize", "--text"], "Hola, Íria Mar-Verde!".encode()
        )
        self.assertEqual((code, err), (0, ""))
        self.assertRegex(json.loads(out), r"^Hola, \[SENSEI-[a-f0-9]{32}-1\]!$")

    def test_safe_cli_exit_codes_and_no_partial_results(self):
        for data in (
            b'{"private":"CliCanary","private":"other"}',
            b'{"private": "CliCanary"\xff}',
            b'{"private": "CliCanary",' + b"[" * 3000 + b"]" * 3000,
            b"CliCanary" + b" " * 393216,
        ):
            code, out, err = run_cli(["privacy", "sanitize"], data)
            self.assertEqual((code, out), (2, ""))
            self.assertNotIn("CliCanary", err)
        code, out, err = run_cli(["privacy", "sanitize", "CliCanary"], b"")
        self.assertEqual((code, out), (2, ""))
        self.assertNotIn("CliCanary", err)
        packet = b'{"earlier":"demo@example.org","later":"demo/.env/CliCanary"}'
        code, out, err = run_cli(["privacy", "sanitize"], packet)
        self.assertEqual((code, out, json.loads(err)), (1, "", {"reason": "policy_block", "count": 1}))
        code, out, err = run_cli(["privacy", "scan"], packet)
        self.assertEqual((code, json.loads(out)["action"], err), (1, "block", ""))
        self.assertNotIn("CliCanary", out)
