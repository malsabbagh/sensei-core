"""Bounded JSON API adapters for an explicitly authorized host transport."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal, Protocol

from ...privacy import Boundary, Prepared, PrivacyError, require_clean
from ...privacy._cli import MAX_INPUT_BYTES, decode_json
from ...usage import Units, UsageError
from .. import Route

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
_MAX_CHUNKS = 4096
State = Literal["not_sent", "rejected", "acknowledged", "unknown"]


@dataclass(frozen=True, slots=True)
class Capabilities:
    suffix: str
    json_object: bool
    reasoning: bool
    tools: bool = False
    streaming: bool = False


CAPABILITIES = MappingProxyType({
    "chat-completions": Capabilities("/chat/completions", True, True),
    "ollama-chat": Capabilities("/chat", True, False),
})


@dataclass(frozen=True, slots=True)
class Admission:
    max_request_bytes: int
    max_response_bytes: int
    max_output_tokens: int
    timeout_seconds: int


@dataclass(frozen=True, slots=True, repr=False)
class HostGrant:
    operation_id: str
    route: Route
    route_alias: str
    attempt: int
    packet: Prepared
    profile: str
    admission: Admission


@dataclass(frozen=True, slots=True, repr=False)
class HttpReply:
    status: int
    chunks: Iterable[bytes]
    complete: bool = True


class Host(Protocol):
    """The original host owns authorization, dispatch journal, and credentials."""

    def admit(self, grant: HostGrant, request_bytes: int) -> bool: ...

    def consume(self, grant: HostGrant) -> bool: ...

    def credential(self, reference: str) -> object: ...

    def post(
        self, endpoint: str, body: bytes, *, credential: object,
        timeout_seconds: int, max_response_bytes: int, mark_sent: Callable[[], None],
    ) -> HttpReply: ...


@dataclass(frozen=True, slots=True, repr=False)
class ApiOutcome:
    operation_id: str | None
    state: State
    reason: str
    usage: Units | None = None
    response: Prepared | None = None

    def to_dict(self):
        result = {"operation_id": self.operation_id, "state": self.state, "reason": self.reason}
        if self.usage is not None:
            result["usage"] = self.usage.to_document()
        return result


class _AdapterError(ValueError):
    """Closed diagnostics for unsupported or invalid transport data."""


def _positive(value: object, upper: int = 2**31 - 1) -> bool:
    return type(value) is int and 1 <= value <= upper


def _validate_admission(grant: HostGrant) -> None:
    admission = grant.admission
    if type(admission) is not Admission or not all(
        _positive(value, maximum)
        for value, maximum in (
            (admission.max_request_bytes, MAX_INPUT_BYTES),
            (admission.max_response_bytes, MAX_INPUT_BYTES),
            (admission.max_output_tokens, 2**31 - 1),
            (admission.timeout_seconds, 2**31 - 1),
        )
    ):
        raise _AdapterError("invalid_admission")
    limits = dict(grant.route.limits)
    for field, bound in (
        ("max_input_bytes", admission.max_request_bytes),
        ("max_output_bytes", admission.max_response_bytes),
        ("max_output_tokens", admission.max_output_tokens),
        ("timeout_seconds", admission.timeout_seconds),
        ("max_calls", grant.attempt),
        ("max_retries", grant.attempt - 1),
    ):
        if field in limits and bound > limits[field]:
            raise _AdapterError("admission_exceeds_route")


def _messages(data):
    if type(data) is not list or not 1 <= len(data) <= 128:
        raise _AdapterError("unsupported_messages")
    if any(
        type(message) is not dict or message.keys() != {"role", "content"}
        or message["role"] not in ("system", "user", "assistant")
        or type(message["content"]) is not str
        for message in data
    ):
        raise _AdapterError("unsupported_messages")


def _temperature(data):
    if "temperature" in data and (
        type(data["temperature"]) not in (int, float) or not 0 <= data["temperature"] <= 2
    ):
        raise _AdapterError("invalid_temperature")


def _request(grant: HostGrant, body: bytes) -> bool:
    """Validate the actual outbound bytes against the selected wire profile."""
    route = grant.route
    capability = CAPABILITIES.get(grant.profile) if type(grant.profile) is str else None
    if (
        route.profile.mode != "api" or route.selection.mode != "api"
        or capability is None or type(route.profile.endpoint_url) is not str
        or not route.profile.endpoint_url.endswith(capability.suffix)
        or (route.selection.reasoning is not None and (
            not capability.reasoning or route.selection.reasoning not in route.profile.reasoning
        ))
        or (route.selection.schemas and (route.profile.schemas is not True or not capability.json_object))
        or route.selection.tools
    ):
        raise _AdapterError("unsupported_api_profile")
    if len(body) > grant.admission.max_request_bytes:
        raise _AdapterError("request_capacity")
    data = decode_json(body)
    if type(data) is not dict or data.get("model") != route.profile.model_id:
        raise _AdapterError("request_model_mismatch")
    _messages(data.get("messages"))
    if data.get("stream", False) is not False:
        raise _AdapterError("streaming_unsupported")
    if grant.profile == "chat-completions":
        if not data.keys() <= {
            "model", "messages", "stream", "temperature", "max_tokens",
            "max_completion_tokens", "reasoning_effort", "response_format",
        }:
            raise _AdapterError("unsupported_request_field")
        tokens = {"max_tokens", "max_completion_tokens"} & data.keys()
        if len(tokens) != 1:
            raise _AdapterError("output_budget_required")
        limit = data[next(iter(tokens))]
        if ("reasoning_effort" in data) != (route.selection.reasoning is not None) or (
            data.get("reasoning_effort") != route.selection.reasoning
        ):
            raise _AdapterError("request_reasoning_mismatch")
        if "response_format" in data and data["response_format"] != {"type": "json_object"}:
            raise _AdapterError("schema_mode_unsupported")
        as_object = "response_format" in data
        _temperature(data)
    else:
        if not data.keys() <= {"model", "messages", "stream", "format", "options"}:
            raise _AdapterError("unsupported_request_field")
        options = data.get("options")
        if type(options) is not dict or not options.keys() <= {"num_predict", "temperature"}:
            raise _AdapterError("unsupported_request_field")
        limit = options.get("num_predict")
        if "format" in data and data["format"] != "json":
            raise _AdapterError("schema_mode_unsupported")
        as_object = "format" in data
        _temperature(options)
    if as_object != route.selection.schemas:
        raise _AdapterError("request_schema_mismatch")
    if not _positive(limit, grant.admission.max_output_tokens):
        raise _AdapterError("output_budget_required")
    return as_object


def _usage(data, profile: str) -> Units | None:
    if profile == "ollama-chat":
        if "prompt_eval_count" not in data and "eval_count" not in data:
            return None
        return Units(input=data.get("prompt_eval_count"), output=data.get("eval_count"))
    usage = data.get("usage")
    if usage is None:
        return None
    if type(usage) is not dict:
        raise UsageError("invalid_usage")
    prompt_details = usage.get("prompt_tokens_details", {})
    completion_details = usage.get("completion_tokens_details", {})
    if type(prompt_details) is not dict or type(completion_details) is not dict:
        raise UsageError("invalid_usage")
    cached = prompt_details.get("cached_tokens")
    reasoning = completion_details.get("reasoning_tokens")
    return Units(
        input=usage.get("prompt_tokens"), output=usage.get("completion_tokens"),
        cached_input=cached, reasoning=reasoning,
        cached_in_input=True if cached is not None else None,
        reasoning_in_output=True if reasoning is not None else None,
    )


def _read(reply: HttpReply, limit: int) -> dict:
    body = bytearray()
    if type(reply.complete) is not bool:
        raise _AdapterError("invalid_response")
    for count, chunk in enumerate(reply.chunks, start=1):
        if type(chunk) is not bytes:
            raise _AdapterError("invalid_response")
        if count > _MAX_CHUNKS or len(body) + len(chunk) > limit:
            raise _AdapterError("response_capacity")
        body.extend(chunk)
    if not reply.complete:
        raise _AdapterError("partial_response")
    value = decode_json(bytes(body))
    if type(value) is not dict:
        raise _AdapterError("invalid_response")
    return value


def _content(data, profile: str, as_object: bool) -> dict:
    if profile == "chat-completions":
        choices = data.get("choices")
        if type(choices) is not list or len(choices) != 1 or type(choices[0]) is not dict:
            raise _AdapterError("invalid_response")
        message = choices[0].get("message")
        finish = choices[0].get("finish_reason")
    else:
        if data.get("done") is not True:
            raise _AdapterError("partial_response")
        message = data.get("message")
        finish = data.get("done_reason", "stop")
    if (
        type(message) is not dict or message.get("role", "assistant") != "assistant"
        or type(message.get("content")) is not str or "tool_calls" in message
        or finish not in ("stop", "length")
    ):
        raise _AdapterError("invalid_response")
    content = message["content"]
    if as_object:
        try:
            content = decode_json(content.encode("utf-8"))
        except (PrivacyError, UnicodeError):
            raise _AdapterError("invalid_structured_response") from None
        if type(content) is not dict:
            raise _AdapterError("invalid_structured_response")
    return {"content": content, "finish": finish}


def _close(reply):
    if type(reply) is HttpReply:
        try:
            close = getattr(reply.chunks, "close", None)
            if callable(close):
                close()
        except Exception:  # noqa: BLE001, S110 - Never expose cleanup errors or replace the outcome.
            pass


def _exchange(boundary, grant, host, body, as_object):
    operation = grant.operation_id
    sent = False
    reply = None

    def mark_sent():
        nonlocal sent
        sent = True

    try:
        if host.admit(grant, len(body)) is not True:
            return ApiOutcome(operation, "not_sent", "budget_denied")
        if host.consume(grant) is not True:
            return ApiOutcome(operation, "not_sent", "grant_unavailable")
        credential = None
        if grant.route.credential_ref is not None:
            credential = host.credential(grant.route.credential_ref)
            if credential is None:
                return ApiOutcome(operation, "not_sent", "credential_unavailable")
        reply = host.post(
            grant.route.profile.endpoint_url, body, credential=credential,
            timeout_seconds=grant.admission.timeout_seconds,
            max_response_bytes=grant.admission.max_response_bytes,
            mark_sent=mark_sent,
        )
        if not sent or type(reply) is not HttpReply or not _positive(reply.status, 599):
            return ApiOutcome(operation, "unknown", "invalid_host_delivery")
        if 400 <= reply.status <= 499 and reply.status != 408:
            return ApiOutcome(operation, "rejected", "provider_rejected")
        if reply.status != 200:
            return ApiOutcome(operation, "unknown", "provider_delivery_unknown")
        data = _read(reply, grant.admission.max_response_bytes)
        content = _content(data, grant.profile, as_object)
        try:
            units = _usage(data, grant.profile)
        except UsageError:
            units = None
            reason = "usage_unavailable"
        else:
            reason = "accepted"
        try:
            result = boundary.receive(
                content, route=grant.route_alias, attempt=grant.attempt,
                capacity=grant.admission.max_response_bytes,
            )
        except PrivacyError:
            return ApiOutcome(operation, "acknowledged", "response_withheld", units)
        return ApiOutcome(operation, "acknowledged", reason, units, result)
    except TimeoutError:
        return ApiOutcome(
            operation, "unknown" if sent else "not_sent",
            "timeout_after_send" if sent else "timeout_before_send",
        )
    except PrivacyError:
        return ApiOutcome(
            operation, "unknown" if sent else "not_sent",
            "invalid_response" if sent else "transport_before_send",
        )
    except _AdapterError as exc:
        reason = str(exc)
        if reason not in {
            "invalid_response", "invalid_structured_response", "partial_response", "response_capacity",
        }:
            reason = "invalid_response"
        return ApiOutcome(
            operation, "unknown" if sent else "not_sent",
            reason if sent else "transport_before_send",
        )
    except Exception:  # noqa: BLE001 - Preserve send certainty if a host or transport callback fails.
        return ApiOutcome(
            operation, "unknown" if sent else "not_sent",
            "transport_after_send" if sent else "transport_before_send",
        )
    finally:
        _close(reply)


def submit(
    boundary: Boundary, *, route: Route, packet: Prepared, grant: HostGrant,
    host: Host, native_action: str = "continue",
) -> ApiOutcome:
    """Verify the full packet before one authorized host attempt and no retry."""
    if (
        type(grant) is not HostGrant or type(grant.operation_id) is not str
        or not _ID.fullmatch(grant.operation_id)
    ):
        return ApiOutcome(None, "not_sent", "invalid_grant")
    try:
        require_clean(grant.operation_id)
    except PrivacyError:
        return ApiOutcome(None, "not_sent", "invalid_grant")
    operation = grant.operation_id
    if (
        type(route) is not Route or type(boundary) is not Boundary or type(packet) is not Prepared
        or type(grant.route) is not Route or grant.route != route or grant.packet is not packet
        or not _positive(grant.attempt)
    ):
        return ApiOutcome(operation, "not_sent", "grant_mismatch")
    try:
        _validate_admission(grant)
    except _AdapterError as exc:
        return ApiOutcome(operation, "not_sent", str(exc))

    outcome = None

    def send(body):
        nonlocal outcome
        try:
            as_object = _request(grant, body)
        except _AdapterError as exc:
            outcome = ApiOutcome(operation, "not_sent", str(exc))
        except PrivacyError:
            outcome = ApiOutcome(operation, "not_sent", "invalid_request")
        else:
            outcome = _exchange(boundary, grant, host, body, as_object)

    try:
        boundary.dispatch(
            packet, channel="model", route=grant.route_alias,
            attempt=grant.attempt, sink=send, native_action=native_action,
        )
    except PrivacyError:
        return ApiOutcome(operation, "not_sent", "privacy_binding_rejected")
    return outcome
