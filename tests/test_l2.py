"""Synthetic host effects, exact wire bytes and API transport outcomes."""

import json
import unittest
from dataclasses import replace

from sensei_core.config import resolve
from sensei_core.privacy import Boundary, PrivacySession
from sensei_core.providers import Registry, Selection, resolve_route
from sensei_core.providers.api import Admission, HostGrant, HttpReply, submit

ORIGIN = "https://fictional.invalid"
ADMISSION = Admission(2048, 2048, 40, 3)
REFERENCE = "secret-reference"
OPERATION = "synthetic-operation"
ROUTE_ALIAS = "review.example"

CHAT_REPLY = {
    "id": "UpstreamIdCanary",
    "choices": [{
        "message": {"role": "assistant", "content": "Write to response-only@example.org"},
        "finish_reason": "stop",
    }],
    "usage": {
        "prompt_tokens": 10,
        "completion_tokens": 6,
        "prompt_tokens_details": {"cached_tokens": 3},
        "completion_tokens_details": {"reasoning_tokens": 2},
    },
}


class FakeHost:
    def __init__(self, post=None):
        self.events = []
        self.approved = None
        self.consumed = set()
        self.reply = post

    def admit(self, grant, request_bytes):
        self.events.append(("admit", request_bytes))
        return grant is self.approved

    def consume(self, grant):
        key = (grant.operation_id, grant.attempt)
        if grant is not self.approved or key in self.consumed:
            return False
        self.consumed.add(key)
        self.events.append(("consume", key))
        return True

    def credential(self, reference):
        self.events.append(("credential", reference))
        return "EphemeralCredentialCanary"

    def post(self, endpoint, body, **kwargs):
        self.events.append(("post", endpoint, body, kwargs))
        if self.reply is not None:
            return self.reply(**kwargs)
        kwargs["mark_sent"]()
        return HttpReply(200, (json.dumps(CHAT_REPLY).encode(),))

    @property
    def sends(self):
        return [event for event in self.events if event[0] == "post"]


def route_for(profile, *, schemas=False, reasoning=None):
    limits = {"max_input_bytes": 4096, "max_output_bytes": 4096, "max_output_tokens": 100,
              "timeout_seconds": 30, "max_calls": 2, "max_retries": 1}
    path = "/api/chat" if profile == "ollama-chat" else "/v1/chat/completions"
    settings = resolve(invocation={
        "provider": "synthetic", "endpoint_ref": "synthetic-host",
        "credential_ref": REFERENCE, "allow_network": True,
    })
    registry = Registry.from_document({"version": 1, "profiles": [{
        "provider": "synthetic", "model": "example", "mode": "api",
        "requires_network": True, "reasoning": ["low"], "schemas": True, "tools": False,
        "limits": limits, "endpoint": {"ref": "synthetic-host", "url": ORIGIN + path},
    }]})
    requested = {"version": 1, "model": "example", "mode": "api", "schemas": schemas}
    if reasoning is not None:
        requested["reasoning"] = reasoning
    return resolve_route(
        registry, settings, Selection.from_document(requested), trusted_origins=(ORIGIN,),
    )


def wire(profile, *, schemas=False, reasoning=None):
    payload = {
        "model": "example", "messages": [{"role": "user", "content": "write to request-only@example.org"}],
    }
    if profile == "ollama-chat":
        payload.update({"stream": False, "options": {"num_predict": 40, "temperature": 0}})
        if schemas:
            payload["format"] = "json"
    else:
        payload["max_tokens"] = 40
        if schemas:
            payload["response_format"] = {"type": "json_object"}
        if reasoning is not None:
            payload["reasoning_effort"] = reasoning
    return payload


def scenario(boundary, host, *, profile="chat-completions", payload=None, admission=ADMISSION,
             schemas=False, reasoning=None):
    route = route_for(profile, schemas=schemas, reasoning=reasoning)
    payload = wire(profile, schemas=schemas, reasoning=reasoning) if payload is None else payload
    packet = boundary.prepare("model", payload, route=ROUTE_ALIAS, attempt=1, capacity=4096)
    grant = HostGrant(OPERATION, route, ROUTE_ALIAS, 1, packet, profile, admission)
    host.approved = grant
    return {"route": route, "packet": packet, "grant": grant, "host": host}


def reply(status, chunks, *, complete=True):
    def send(**kwargs):
        kwargs["mark_sent"]()
        return HttpReply(status, chunks, complete)
    return send


class TransportTests(unittest.TestCase):
    def test_exact_chat_bytes_and_normalized_usage(self):
        with PrivacySession() as task:
            host = FakeHost()
            boundary = Boundary(task)
            options = scenario(boundary, host, reasoning="low")
            result = submit(boundary, **options)
            repeated = submit(boundary, **options)
        self.assertEqual((result.state, result.operation_id), ("acknowledged", OPERATION))
        self.assertEqual((repeated.state, repeated.reason), ("not_sent", "grant_unavailable"))
        self.assertEqual(len(host.sends), 1)
        _, endpoint, actual, policy = host.sends[0]
        self.assertEqual(actual, options["packet"].body)
        self.assertEqual(endpoint, ORIGIN + "/v1/chat/completions")
        self.assertEqual(policy["credential"], "EphemeralCredentialCanary")
        self.assertEqual(policy["timeout_seconds"], 3)
        self.assertEqual(policy["max_response_bytes"], 2048)
        self.assertNotIn(b"request-only", actual)
        self.assertNotIn(b"EphemeralCredentialCanary", actual)
        self.assertNotIn(b"response-only", result.response.body)
        self.assertNotIn("UpstreamIdCanary", json.dumps(result.to_dict()))
        self.assertEqual(result.usage.billable(), {
            "input": 7, "cached_input": 3, "output": 4, "reasoning": 2,
        })

    def test_ollama_distinct_json_schema(self):
        data = b'{"message":{"role":"assistant","content":"{\\"ok\\":true}"},'
        chunks = (data, b'"done":true,"prompt_eval_count":7,"eval_count":3}')
        host = FakeHost(reply(200, chunks))
        with PrivacySession() as task:
            boundary = Boundary(task)
            result = submit(boundary, **scenario(boundary, host, profile="ollama-chat", schemas=True))
        self.assertEqual(result.state, "acknowledged")
        self.assertEqual(json.loads(result.response.body), {"content": {"ok": True}, "finish": "stop"})
        self.assertEqual(result.usage.to_document(), {"input": 7, "output": 3})
        self.assertEqual(host.sends[0][1], ORIGIN + "/api/chat")

    def test_timeout_delivery_and_original_operation(self):
        def timeout(after):
            def post(**kwargs):
                if after:
                    kwargs["mark_sent"]()
                raise TimeoutError("RawTimeoutCanary")
            return post

        for after, expected in (
            (False, ("not_sent", "timeout_before_send")),
            (True, ("unknown", "timeout_after_send")),
        ):
            with self.subTest(after=after), PrivacySession() as task:
                host = FakeHost(timeout(after))
                boundary = Boundary(task)
                options = scenario(boundary, host)
                result = submit(boundary, **options)
                repeated = submit(boundary, **options)
                self.assertEqual((result.state, result.reason), expected)
                self.assertEqual(result.operation_id, OPERATION)
                self.assertEqual(repeated.reason, "grant_unavailable")
                self.assertEqual(len(host.sends), 1)
                self.assertNotIn("RawTimeoutCanary", json.dumps(result.to_dict()))

    def test_partial_malformed_oversized_and_rejected_replies(self):
        closed = []

        def interrupted():
            try:
                yield b'{"choices":'
                raise ConnectionError("RawStreamCanary")
            finally:
                closed.append(True)

        for behavior, expected in (
            (reply(200, interrupted()), ("unknown", "transport_after_send")),
            (reply(200, (b"{}",), complete=False), ("unknown", "partial_response")),
            (reply(200, (b'{"secret":"RawResponseCanary",',)), ("unknown", "invalid_response")),
            (reply(200, (b"!" * 3000,)), ("unknown", "response_capacity")),
            (reply(403, (b"RawRejectCanary",)), ("rejected", "provider_rejected")),
            (reply(503, (b"RawServerCanary",)), ("unknown", "provider_delivery_unknown")),
        ):
            with self.subTest(expected=expected), PrivacySession() as task:
                host = FakeHost(behavior)
                boundary = Boundary(task)
                result = submit(boundary, **scenario(boundary, host))
                self.assertEqual((result.state, result.reason), expected)
                self.assertEqual(result.operation_id, OPERATION)
                self.assertEqual(len(host.sends), 1)
                self.assertNotIn("Canary", json.dumps(result.to_dict()))
        self.assertEqual(closed, [True])

    def test_zero_effects_on_budget_policy_format_and_route_mismatch(self):
        with PrivacySession() as task, PrivacySession() as other:
            host = FakeHost()
            boundary = Boundary(task)
            options = scenario(boundary, host)
            tampered = replace(options["packet"], body=b'{"canary":"RawMutationCanary"}')
            for result, reason in (
                (submit(boundary, **(options | {"route": route_for("ollama-chat")})), "grant_mismatch"),
                (submit(boundary, **(options | {"packet": tampered})), "grant_mismatch"),
                (submit(Boundary(other), **options), "privacy_binding_rejected"),
                (submit(boundary, **options, native_action="block"), "privacy_binding_rejected"),
                (submit(boundary, **(options | {
                    "grant": replace(options["grant"], admission=replace(ADMISSION, max_request_bytes=1)),
                })), "request_capacity"),
                (submit(boundary, **(options | {
                    "grant": replace(options["grant"], profile="ollama-chat"),
                })), "unsupported_api_profile"),
                (submit(boundary, **(options | {
                    "grant": replace(options["grant"], admission=replace(ADMISSION, timeout_seconds=31)),
                })), "admission_exceeds_route"),
            ):
                self.assertEqual((result.state, result.reason), ("not_sent", reason))
            # P3 binds current session policy as well as the exact bytes.
            task._actions["email"] = "block"
            self.assertEqual(submit(boundary, **options).reason, "privacy_binding_rejected")
        self.assertEqual(host.events, [])

    def test_budget_denial_and_missing_credentials_do_not_send(self):
        with PrivacySession() as task:
            host = FakeHost()
            boundary = Boundary(task)
            options = scenario(boundary, host)
            host.approved = None
            result = submit(boundary, **options)
            self.assertEqual((result.state, result.reason), ("not_sent", "budget_denied"))
            self.assertEqual([event[0] for event in host.events], ["admit"])
            host.approved = options["grant"]
            host.credential = lambda _: None
            result = submit(boundary, **options)
            self.assertEqual((result.state, result.reason), ("not_sent", "credential_unavailable"))
            self.assertEqual(host.sends, [])


    def test_request_validation_retains_strict_flags_and_route_caps(self):
        with PrivacySession() as task:
            boundary, host = Boundary(task), FakeHost()
            for profile, payload, reason in (
                ("chat-completions", wire("chat-completions") | {"temperature": False}, "invalid_temperature"),
                ("ollama-chat", wire("ollama-chat") | {"options": {"num_predict": 40, "temperature": True}},
                 "invalid_temperature"),
                ("chat-completions", wire("chat-completions") | {"reasoning_effort": None},
                 "request_reasoning_mismatch"),
                ("chat-completions", wire("chat-completions") | {"max_tokens": True}, "output_budget_required"),
                ("ollama-chat", wire("ollama-chat") | {"stream": 0}, "streaming_unsupported"),
            ):
                with self.subTest(reason=reason):
                    result = submit(boundary, **scenario(boundary, host, profile=profile, payload=payload))
                    self.assertEqual((result.state, result.reason), ("not_sent", reason))
            options = scenario(boundary, host, schemas=True)
            route = options["route"]
            inconsistent = replace(route, profile=replace(route.profile, schemas=False))
            options.update(route=inconsistent, grant=replace(options["grant"], route=inconsistent))
            result = submit(boundary, **options)
            self.assertEqual((result.state, result.reason), ("not_sent", "unsupported_api_profile"))
            options = scenario(boundary, host, admission=replace(ADMISSION, max_output_tokens=101))
            result = submit(boundary, **options)
            self.assertEqual((result.state, result.reason), ("not_sent", "admission_exceeds_route"))
        self.assertEqual(host.events, [])
