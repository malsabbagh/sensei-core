"""Synthetic final-boundary, fake HTTP, and subprocess adapter tests."""

import json
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sensei_core.privacy import (
    Attachment,
    Boundary,
    Finding,
    NativeWorkspace,
    PrivacyError,
    PrivacySession,
)


class FakeHttp:
    def __init__(self):
        self.requests = []

    def send(self, body):
        self.requests.append(body)
        return b'{"answer":"response-only@example.org","status":"accepted"}'


def prepared(boundary, channel="model", payload=None, **options):
    return boundary.prepare(
        channel, {"text": "safe"} if payload is None else payload,
        **({"route": "example", "attempt": 1, "capacity": 4096} | options),
    )


def dispatch(boundary, packet, sink, channel="model", **options):
    return boundary.dispatch(
        packet, channel=channel, sink=sink,
        **({"route": "example", "attempt": 1} | options),
    )


class BoundaryTests(unittest.TestCase):
    def test_http_and_all_follow_on_channels_project_at_final_assembly(self):
        http = FakeHttp()
        payload = {
            "prompt": "prompt-only@example.org",
            "tools": [{"name": "approved", "description": "tool-schema@example.org"}],
            "diagnostic": {"password": "DiagnosticOnlyCanary"},
        }
        with PrivacySession() as task:
            boundary = Boundary(task, approved_tools=("approved",))
            plan = prepared(
                boundary, payload=payload,
                metadata={"operator": "metadata-only@example.org", "authorization": "MetaKeyCanary"},
                attachments=(
                    Attachment("notes.txt", b"attachment-only@example.org"),
                    Attachment("structured.json", b'{"cookie":"AttachmentCookieCanary"}', "application/json"),
                ),
            )
            payload["prompt"] = "post-assembly@example.org"
            sent = dispatch(boundary, plan, http.send, response_capacity=256)
            self.assertEqual(http.requests, [plan.body])
            self.assertEqual(sent.receipt.body_bytes, len(http.requests[0]))
            self.assertEqual(json.loads(http.requests[0])["tools"][0]["name"], "approved")
            self.assertNotIn(b"response-only", sent.response.body)

            tool_out = boundary.prepare(
                "tool", {"detail": "tool-return-only@example.org"},
                route="approved", attempt=1, capacity=128,
            )
            tool_capture = []
            dispatch(boundary, tool_out, tool_capture.append, "tool", route="approved")
            self.assertNotIn(b"tool-return-only", tool_capture[0])

            for index, channel in enumerate(
                ("repair", "retry", "enrichment", "embedding", "log", "annotation", "cache", "export", "handoff"),
                start=2,
            ):
                with self.subTest(channel=channel):
                    canary = channel + "-only@example.org"
                    body = {
                        "fresh": canary,
                        "model_output": json.loads(sent.response.body),
                        "tool_result": json.loads(tool_capture[0]),
                    }
                    seen = []
                    output = prepared(boundary, channel, body, attempt=index)
                    receipt = dispatch(boundary, output, seen.append, channel, attempt=index).receipt
                    self.assertEqual(seen, [output.body])
                    self.assertNotIn(canary.encode(), output.body)
                    self.assertNotIn(b"response-only", output.body)
                    self.assertNotIn(b"tool-return-only", output.body)
                    self.assertEqual(receipt.to_dict()["channel"], channel)

        evidence = http.requests[0] + json.dumps(sent.receipt.to_dict()).encode()
        for marker in (
            b"prompt-only", b"tool-schema", b"DiagnosticOnlyCanary", b"metadata-only",
            b"MetaKeyCanary", b"attachment-only", b"AttachmentCookieCanary",
            b"post-assembly", b"response-only", b"example.org",
        ):
            self.assertNotIn(marker, evidence)
        self.assertNotIn("SENSEI", json.dumps(sent.receipt.to_dict()))

    def test_decoded_response_projection_preserves_input_and_seals_a_snapshot(self):
        response = {"rows": [{"email": "fixture@example.org", "label": "before"}]}
        with PrivacySession() as task:
            boundary = Boundary(task)
            received = boundary.receive(response, route="example", attempt=1, capacity=4096)
            self.assertEqual(response, {"rows": [{"email": "fixture@example.org", "label": "before"}]})
            response["rows"][0].update(email="changed@example.org", label="after")
            observed = []
            dispatch(boundary, received, observed.append, "response")
            self.assertEqual(observed, [received.body])
            self.assertEqual(json.loads(observed[0])["rows"][0]["label"], "before")
            self.assertNotIn(b"example.org", observed[0])

    def test_native_only_receives_manifest_and_screened_response(self):
        calls = []

        def fake_native(stdin, files):
            with tempfile.TemporaryDirectory() as temp:
                base = Path(temp)
                for path, contents in files:
                    target = base / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(contents)
                script = (
                    "import json, pathlib, sys;"
                    "data={str(p):p.read_text() for p in pathlib.Path('.').rglob('*') if p.is_file()};"
                    "print(json.dumps({'files':data,'input':json.load(sys.stdin),"
                    "'message':'native-'+'response@example.org'}));"
                    "print('native-'+'stderr@example.org',file=sys.stderr)"
                )
                result = subprocess.run(
                    [sys.executable, "-I", "-B", "-c", script],
                    input=stdin, capture_output=True, check=True, timeout=5, cwd=base,
                )
                calls.append((stdin, tuple(result.args), base, files))
                return {"stdout": json.loads(result.stdout), "stderr": result.stderr.decode()}

        originals = NativeWorkspace((("demo/source.py", 'print("native-file@example.org")\n'),))
        with PrivacySession() as task:
            boundary = Boundary(task, native_routes=("example",))
            packet = prepared(boundary, "native", {"prompt": "native-stdin@example.org"}, workspace=originals)
            with self.assertRaisesRegex(PrivacyError, "^native_isolation_required$"):
                dispatch(boundary, packet, fake_native, "native")
            self.assertEqual(calls, [])
            result = dispatch(
                boundary, packet, fake_native, "native", isolated=True, response_capacity=2048,
            )
        self.assertEqual(len(calls), 1)
        stdin, argv, root, files = calls[0]
        self.assertFalse(root.exists())
        self.assertIn("native-file", originals.files[0][1])
        self.assertEqual(files[0][0], "demo/source.py")
        self.assertNotIn(b"native-file", files[0][1])
        self.assertNotIn("native-stdin", repr(argv))
        self.assertNotIn(b"native-stdin", stdin)
        self.assertNotIn(b"native-response", result.response.body)
        self.assertNotIn(b"native-stderr", result.response.body)
        self.assertEqual(result.receipt.file_count, 1)

    def test_wrong_bytes_route_attempt_policy_or_session_never_send(self):
        calls = []
        with PrivacySession() as task, PrivacySession() as receiver:
            boundary = Boundary(task)
            safe = prepared(boundary, payload={"text": "greeting"})
            for candidate, options in (
                (replace(safe, body=b'{"unsafe":"tampered@example.org"}'), {}),
                (replace(safe, files=(("new.py", b"native-canary"),)), {}),
                (replace(safe, _capacity=4097), {}),
                (safe, {"route": "wrong"}),
                (safe, {"attempt": 2}),
                (safe, {"channel": "retry"}),
            ):
                with self.assertRaisesRegex(PrivacyError, "^binding_mismatch$"):
                    dispatch(boundary, candidate, calls.append, **options)
            with self.assertRaisesRegex(PrivacyError, "^binding_mismatch$"):
                dispatch(Boundary(receiver), safe, calls.append)
            with self.assertRaisesRegex(PrivacyError, "^native_treatment_required$"):
                dispatch(boundary, safe, calls.append, native_action="block")
            # A newly tightened live policy invalidates outstanding binds.
            task._actions["email"] = "block"
            with self.assertRaisesRegex(PrivacyError, "^binding_mismatch$"):
                dispatch(boundary, safe, calls.append)
        self.assertEqual(calls, [])

    def test_uninspectable_channels_and_unapproved_views_never_dispatch(self):
        calls = []
        with PrivacySession() as task:
            boundary = Boundary(task, native_routes=("example",))
            malformed = (
                ("model", {"attachments": [{"file_id": "opaqueCanary"}]}, {}, "channel_unsupported"),
                ("model", {"image_url": "opaqueCanary"}, {}, "channel_unsupported"),
                ("model", {"tools": [{"name": "unapproved"}]}, {}, "tool_view_required"),
                ("tool", {"text": "safe"}, {}, "tool_view_required"),
                ("native", {"text": "safe"}, {"workspace": "/opaqueCanary"}, "workspace_projection_required"),
                ("native", {"text": "safe"}, {
                    "workspace": NativeWorkspace((("test/../hidden.py", "opaqueCanary"),)),
                }, "workspace_path_unsupported"),
                ("native", {"text": "safe"}, {
                    "workspace": NativeWorkspace((("test", "x"), ("Test/hidden.py", "opaqueCanary"))),
                }, "projection_path_collision"),
                ("model", {"text": "safe"}, {
                    "attachments": (Attachment("notes.txt", b"opaqueCanary", "application/octet-stream"),),
                }, "attachment_unsupported"),
                ("model", {"text": "safe"}, {
                    "attachments": (Attachment("other/.env", b"opaqueCanary"),),
                }, "policy_block"),
            )
            for channel, payload, options, error in malformed:
                with self.subTest(error=error), self.assertRaisesRegex(PrivacyError, f"^{error}$"):
                    packet = prepared(boundary, channel, payload, **options)
                    dispatch(boundary, packet, calls.append, channel, isolated=True)
        self.assertEqual(calls, [])

    def test_prepare_refuses_attachment_identity_changed_by_recognizer(self):
        attachment = Attachment("notes.txt", b"synthetic attachment")
        for value in (attachment.name, attachment.media_type):
            def recognize(text, expected=value):
                return [Finding("name", 0, len(text))] if text == expected else []

            with self.subTest(value=value), PrivacySession(recognizer=recognize) as task:
                boundary = Boundary(task)
                with self.assertRaisesRegex(PrivacyError, "^projection_path_treatment$"):
                    prepared(
                        boundary, payload={"text": "fixture@example.org"}, attachments=(attachment,),
                    )
                self.assertEqual(task._aliases, {})

    def test_expansion_is_measured_before_send_and_projection_is_atomic(self):
        http = FakeHttp()
        with PrivacySession() as task:
            boundary = Boundary(task)
            body = {"text": "a@b.io"}
            raw_size = len(json.dumps(body, separators=(",", ":")).encode())
            with self.assertRaisesRegex(PrivacyError, "^filtered_capacity$"):
                send = prepared(boundary, payload=body, capacity=raw_size)
                dispatch(boundary, send, http.send)
            self.assertEqual((task._aliases, http.requests), ({}, []))
            expanded = prepared(boundary, payload=body)
            self.assertGreater(len(expanded.body), raw_size)
            exact = prepared(boundary, payload=body, capacity=len(expanded.body))
            dispatch(boundary, exact, http.send)
            self.assertEqual(http.requests, [exact.body])

    def test_filter_and_sink_errors_are_redacted(self):
        calls = []

        def broken_filter(text):
            if "FailLate" in text:
                raise RuntimeError("RawFilterCanary")
            return []

        def broken_sink(body):
            calls.append(body)
            raise RuntimeError("RawSinkCanary")

        with PrivacySession(recognizer=broken_filter, require_recognizer=True) as task:
            boundary = Boundary(task)
            with self.assertRaisesRegex(PrivacyError, "^recognizer_failed$") as failure:
                packet = prepared(boundary, payload=["early@example.org", "FailLate"])
                dispatch(boundary, packet, broken_sink)
            self.assertIsNone(failure.exception.__context__)
            self.assertEqual((calls, task._aliases), ([], {}))
            packet = prepared(boundary)
            with self.assertRaisesRegex(PrivacyError, "^sink_failed$") as failure:
                dispatch(boundary, packet, broken_sink)
            self.assertIsNone(failure.exception.__context__)
            self.assertEqual(calls, [packet.body])

        def unsupported_schema(text):
            return [Finding("name", 0, len(text))] if text == "attachments" else []

        with PrivacySession(recognizer=unsupported_schema) as task:
            boundary = Boundary(task)
            with self.assertRaisesRegex(PrivacyError, "^boundary_schema_treatment$"):
                prepared(boundary, attachments=(Attachment("notes.txt", b"safe"),))

    def test_receiver_rechecks_local_policy(self):
        with PrivacySession() as first:
            shared = prepared(Boundary(first), "handoff", payload={"text": "ordinary source"}).body
        policy = {"version": "sensei.privacy/1", "overrides": {"name": "block"}}

        def receiver(text):
            return [Finding("name", 0, len(text))] if text == "ordinary source" else []

        with (
            PrivacySession(policy=policy, recognizer=receiver, require_recognizer=True) as second,
            self.assertRaisesRegex(PrivacyError, "^policy_block$"),
        ):
            Boundary(second).receive(shared, route="recipient", attempt=1, capacity=128)
