"""Prepare and verify an exact, inspectable packet at the final local boundary."""

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass

from . import PrivacyError
from ._cli import MAX_INPUT_BYTES, decode_json
from .session import PrivacySession

_CHANNELS = frozenset({
    "model", "native", "tool", "repair", "retry", "enrichment", "embedding",
    "response", "log", "cache", "annotation", "export", "handoff",
})
_ROUTE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")
_COMPONENT = re.compile(r"[A-Za-z0-9_.-]{1,96}")
_UNINSPECTABLE = frozenset({
    "attachments", "audio_url", "binary", "file_data", "file_id", "image_url",
    "input_audio", "native_workspace", "workspace",
})
_LIMIT = 4096


@dataclass(frozen=True, slots=True, repr=False)
class Attachment:
    """An inline attachment with a clean relative name and declared encoding."""

    name: str
    content: bytes
    media_type: str = "text/plain"


@dataclass(frozen=True, slots=True, repr=False)
class NativeWorkspace:
    """Complete product-approved relative text-file projection."""

    files: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True, repr=False)
class Prepared:
    """The exact screened bytes for a single route and attempt."""

    body: bytes
    files: tuple[tuple[str, bytes], ...]
    _capacity: int
    _seal: bytes

    def __reduce__(self):
        raise PrivacyError("prepared_serialization_unsupported")


@dataclass(frozen=True, slots=True)
class BoundaryReceipt:
    """Content-free telemetry suitable for logs."""

    channel: str
    body_bytes: int
    file_bytes: int
    file_count: int

    def to_dict(self):
        return {
            "version": "sensei.privacy-boundary/1",
            "channel": self.channel,
            "body_bytes": self.body_bytes,
            "file_bytes": self.file_bytes,
            "file_count": self.file_count,
        }


@dataclass(frozen=True, slots=True, repr=False)
class DispatchResult:
    receipt: BoundaryReceipt
    response: Prepared | None


def _json(value) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True,
    ).encode("utf-8")


def _routes(routes) -> frozenset[str]:
    if (
        type(routes) is not tuple or len(routes) > 256
        or any(type(route) is not str or not _ROUTE.fullmatch(route) for route in routes)
    ):
        raise PrivacyError("invalid_routes")
    return frozenset(routes)


def _context(channel, route, attempt, capacity, native_action):
    if type(native_action) is not str or native_action != "continue":
        raise PrivacyError("native_treatment_required")
    if (
        type(channel) is not str or channel not in _CHANNELS
        or type(route) is not str or not _ROUTE.fullmatch(route)
        or type(attempt) is not int or not 1 <= attempt <= 2**31 - 1
        or type(capacity) is not int or not 0 <= capacity <= 2**31 - 1
    ):
        raise PrivacyError("invalid_boundary_context")


def _path(name) -> str:
    if (
        type(name) is not str or not 1 <= len(name) <= 256
        or any(
            part in {".", ".."} or not _COMPONENT.fullmatch(part)
            for part in name.split("/")
        )
    ):
        raise PrivacyError("workspace_path_unsupported")
    return name


def _decode_text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeError:
        pass
    raise PrivacyError("attachment_unsupported")


def _attachments(attachments) -> list[dict]:
    if type(attachments) is not tuple or len(attachments) > _LIMIT:
        raise PrivacyError("attachment_unsupported")
    out = []
    names = set()
    total = 0
    for attachment in attachments:
        if (
            type(attachment) is not Attachment or type(attachment.content) is not bytes
            or type(attachment.media_type) is not str
            or attachment.media_type not in {"text/plain", "application/json"}
        ):
            raise PrivacyError("attachment_unsupported")
        total += len(attachment.content)
        if total > MAX_INPUT_BYTES:
            raise PrivacyError("input_capacity")
        name = _path(attachment.name)
        if name.casefold() in names:
            raise PrivacyError("projection_path_collision")
        names.add(name.casefold())
        value = (
            decode_json(attachment.content) if attachment.media_type == "application/json"
            else _decode_text(attachment.content)
        )
        out.append({"name": name, "content_type": attachment.media_type, "content": value})
    return out


def _workspace(workspace) -> list[dict]:
    if (
        type(workspace) is not NativeWorkspace or type(workspace.files) is not tuple
        or len(workspace.files) > _LIMIT
    ):
        raise PrivacyError("workspace_projection_required")
    projection = []
    paths = set()
    for item in workspace.files:
        if type(item) is not tuple or len(item) != 2 or type(item[1]) is not str:
            raise PrivacyError("workspace_file_unsupported")
        name = _path(item[0])
        if name.casefold() in paths:
            raise PrivacyError("projection_path_collision")
        paths.add(name.casefold())
        projection.append({"path": name, "code": item[1]})
    for path in paths:
        parts = path.split("/")
        if any("/".join(parts[:index]) in paths for index in range(1, len(parts))):
            raise PrivacyError("projection_path_collision")
    return projection


def _inspect_channels(value, tools, *, inline_attachments=()):
    """Refuse undeclared handles and unapproved tools before the full projection."""
    pending = [value]
    visited = 0
    while pending:
        item = pending.pop()
        visited += 1
        if type(item) is dict:
            if visited + len(pending) + len(item) > _LIMIT:
                raise PrivacyError("input_capacity")
            for key, child in item.items():
                if type(key) is not str:
                    raise PrivacyError("invalid_input")
                if len(key) > 65536:
                    raise PrivacyError("input_capacity")
                key = key.casefold().replace("-", "_")
                if key in _UNINSPECTABLE and not (
                    key == "attachments" and child is inline_attachments
                ):
                    raise PrivacyError("channel_unsupported")
                if key == "tools" and (
                    type(child) is not list or len(child) > 256
                    or any(
                        type(spec) is not dict or type(spec.get("name")) is not str
                        or spec["name"] not in tools
                        for spec in child
                    )
                ):
                    raise PrivacyError("tool_view_required")
                pending.append(child)
        elif type(item) is list:
            if visited + len(pending) + len(item) > _LIMIT:
                raise PrivacyError("input_capacity")
            pending.extend(item)


def _counts(channel, body, files, capacity) -> BoundaryReceipt:
    size = sum(len(name.encode("ascii")) + len(content) for name, content in files)
    if len(body) + size > capacity:
        raise PrivacyError("filtered_capacity")
    return BoundaryReceipt(channel, len(body), size, len(files))


class Boundary:
    """Bind a task projection to its exact bytes, policy, route, and attempt."""

    def __init__(
        self, session: PrivacySession, *,
        approved_tools: tuple[str, ...] = (), native_routes: tuple[str, ...] = (),
    ):
        if type(session) is not PrivacySession:
            raise PrivacyError("session_unavailable")
        session._available()
        self._session = session
        self._tools = _routes(approved_tools)
        self._native_routes = _routes(native_routes)
        self._key = secrets.token_bytes(32)

    def __reduce__(self):
        raise PrivacyError("boundary_serialization_unsupported")

    def _route_allowed(self, channel, route):
        if channel == "tool" and route not in self._tools:
            raise PrivacyError("tool_view_required")
        if channel == "native" and route not in self._native_routes:
            raise PrivacyError("native_isolation_required")

    def _seal(self, channel, route, attempt, capacity, body, files):
        manifest = {
            "channel": channel,
            "route": route,
            "attempt": attempt,
            "capacity": capacity,
            "policy": self._session._actions,
            "body": hashlib.sha256(body).hexdigest(),
            "files": [(name, hashlib.sha256(content).hexdigest()) for name, content in files],
        }
        return hmac.digest(self._key, _json(manifest), "sha256")

    def prepare(
        self, channel: str, payload, *, route: str, attempt: int, capacity: int,
        attachments: tuple[Attachment, ...] = (), metadata: dict | None = None,
        workspace: NativeWorkspace | None = None, native_action: str = "continue",
    ) -> Prepared:
        """Screen the assembled JSON request and every declared inline channel."""
        self._session._available()
        _context(channel, route, attempt, capacity, native_action)
        self._route_allowed(channel, route)
        if channel != "native" and workspace is not None:
            raise PrivacyError("channel_unsupported")
        files = _workspace(workspace) if channel == "native" else []
        added = _attachments(attachments)
        _inspect_channels(payload, self._tools)
        if metadata is not None:
            _inspect_channels(metadata, self._tools)
        for attachment in added:
            _inspect_channels(attachment["content"], self._tools)
        if added or metadata is not None:
            if type(payload) is not dict or (
                metadata is not None and (type(metadata) is not dict or "metadata" in payload)
            ):
                raise PrivacyError("invalid_boundary_payload")
            payload = dict(payload)
            if metadata is not None:
                payload["metadata"] = metadata
            if added:
                payload["attachments"] = added

        def finalize(projected):
            if projected.keys() != {"body", "files"}:
                raise PrivacyError("boundary_schema_treatment")
            clean_body = projected["body"]
            clean_files = projected["files"]
            if metadata is not None and "metadata" not in clean_body:
                raise PrivacyError("boundary_schema_treatment")
            if added:
                if "attachments" not in clean_body or any(
                    item.keys() != {"name", "content_type", "content"}
                    for item in clean_body["attachments"]
                ):
                    raise PrivacyError("boundary_schema_treatment")
                if [(item["name"], item["content_type"]) for item in added] != [
                    (item["name"], item["content_type"]) for item in clean_body["attachments"]
                ]:
                    raise PrivacyError("projection_path_treatment")
            _inspect_channels(
                clean_body, self._tools,
                inline_attachments=clean_body["attachments"] if added else (),
            )
            if any(item.keys() != {"path", "code"} for item in clean_files):
                raise PrivacyError("boundary_schema_treatment")
            if [item["path"] for item in files] != [item["path"] for item in clean_files]:
                raise PrivacyError("projection_path_treatment")
            body = _json(clean_body)
            manifest = tuple(sorted(
                (item["path"], item["code"].encode("utf-8")) for item in clean_files
            ))
            _counts(channel, body, manifest, capacity)
            seal = self._seal(channel, route, attempt, capacity, body, manifest)
            return Prepared(body, manifest, capacity, seal)

        return self._session._run(
            {"body": payload, "files": files},
            native_action=native_action, emit=True, finalize=finalize,
        )[0]

    def receive(
        self, result, *, route: str, attempt: int, capacity: int,
        native_action: str = "continue",
    ) -> Prepared:
        """Screen a decoded result or declared UTF-8 JSON response before local reuse."""
        self._session._available()
        _context("response", route, attempt, capacity, native_action)
        value = decode_json(result) if type(result) is bytes else result
        return self.prepare(
            "response", value, route=route, attempt=attempt, capacity=capacity,
            native_action=native_action,
        )

    def dispatch(
        self, prepared: Prepared, *, channel: str, route: str, attempt: int, sink,
        isolated: bool = False, native_action: str = "continue",
        response_capacity: int | None = None,
    ) -> DispatchResult:
        """Verify and supply only the sealed immutable data to an authorized sink."""
        self._session._available()
        if type(prepared) is not Prepared:
            raise PrivacyError("prepared_packet_required")
        body, files = prepared.body, prepared.files
        capacity, seal = prepared._capacity, prepared._seal
        _context(channel, route, attempt, capacity, native_action)
        self._route_allowed(channel, route)
        if not callable(sink):
            raise PrivacyError("sink_unavailable")
        if channel == "native" and isolated is not True:
            raise PrivacyError("native_isolation_required")
        if response_capacity is not None:
            _context("response", route, attempt, response_capacity, native_action)
        if (
            type(body) is not bytes or type(files) is not tuple or len(files) > _LIMIT
            or type(seal) is not bytes or len(seal) != 32
            or any(
                type(item) is not tuple or len(item) != 2
                or type(item[0]) is not str or not item[0].isascii()
                or len(item[0]) > 256 or type(item[1]) is not bytes
                for item in files
            )
        ):
            raise PrivacyError("prepared_packet_invalid")
        receipt = _counts(channel, body, files, capacity)
        if not hmac.compare_digest(seal, self._seal(channel, route, attempt, capacity, body, files)):
            raise PrivacyError("binding_mismatch")
        try:
            result = sink(body, files) if channel == "native" else sink(body)
        except Exception:  # noqa: BLE001, S110 - Discard sink error details before reporting failure.
            pass
        else:
            projected = None
            if response_capacity is not None:
                projected = self.receive(
                    result, route=route, attempt=attempt, capacity=response_capacity,
                )
            return DispatchResult(receipt, projected)
        raise PrivacyError("sink_failed")
