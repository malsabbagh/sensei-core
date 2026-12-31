"""Closed native CLI fixture dialects. Vendor protocol drift holds the operation."""

import json
import re

from ...usage import Units, UsageError

_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}")
_EFFORTS = frozenset({"none", "minimal", "low", "medium", "high", "xhigh"})


class NativeError(ValueError):
    """A stable diagnostic with no environment, path or process output."""


def arguments(profile, reasoning):
    model = profile.model_id
    if not _MODEL.fullmatch(model):
        raise NativeError("unsupported_model_identity")
    prefix = (profile.executable,)
    if profile.provider == "codex":
        options = ()
        if reasoning is not None:
            if reasoning not in _EFFORTS:
                raise NativeError("unsupported_reasoning")
            options = ("-c", f'model_reasoning_effort="{reasoning}"')
        return (
            *prefix, "--no-daemon", "--ask-for-approval", "never", "exec", "--json",
            "--ephemeral", "--ignore-user-config", "--ignore-rules", "--sandbox", "read-only",
            "--skip-git-repo-check", "--disable", "shell_tool", "--disable", "plugins",
            "-c", 'web_search="disabled"', "-c", 'model_provider="openai"',
            *options, "--model", model, "-",
        )
    if profile.provider == "gemini-cli":
        if reasoning is not None:
            raise NativeError("unsupported_reasoning")
        return (
            *prefix, "--output-format", "stream-json", "--approval-mode", "default", "--sandbox",
            "--model", model, "--prompt", "Return the requested answer from stdin. Do not use tools.",
        )
    raise NativeError("unsupported_native_protocol")


def _fail():
    raise NativeError("invalid_native_output")


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        _fail()
    return result


def _fields(value, required, optional=()):
    if type(value) is not dict or not required <= value.keys() <= required | set(optional):
        _fail()


def _usage(data, *, cached=False, tool_count=False):
    optional = set()
    if cached:
        optional.add("cached_input_tokens")
    if tool_count:
        optional.add("tool_calls")
    _fields(data, {"input_tokens", "output_tokens"}, optional)
    if tool_count and (type(data.get("tool_calls")) is not int or data["tool_calls"] != 0):
        _fail()
    if type(data["input_tokens"]) is not int or type(data["output_tokens"]) is not int:
        _fail()
    try:
        return Units(
            input=data["input_tokens"], cached_input=data.get("cached_input_tokens"),
            output=data["output_tokens"], cached_in_input=True, reasoning_in_output=True,
        )
    except UsageError:
        _fail()


def _codex(rows):
    if len(rows) != 4:
        _fail()
    thread, start, message, done = rows
    _fields(thread, {"type", "thread_id"})
    _fields(start, {"type"})
    _fields(message, {"type", "item"})
    _fields(done, {"type", "usage"})
    if tuple(row["type"] for row in rows) != (
        "thread.started", "turn.started", "item.completed", "turn.completed",
    ) or type(thread["thread_id"]) is not str or not thread["thread_id"]:
        _fail()
    item = message["item"]
    _fields(item, {"type", "text"}, {"id"})
    if item["type"] != "agent_message" or type(item["text"]) is not str or not item["text"]:
        _fail()
    return item["text"], _usage(done["usage"], cached=True)


def _gemini(rows, model):
    if len(rows) < 3:
        _fail()
    init, *messages, terminal = rows
    _fields(init, {"type", "model"}, {"session_id"})
    _fields(terminal, {"type", "status", "model", "stats"})
    if (init["type"], init["model"], terminal["type"], terminal["status"], terminal["model"]) != (
        "init", model, "result", "success", model,
    ):
        _fail()
    output = []
    for row in messages:
        _fields(row, {"type", "role", "content", "delta"})
        if (
            (row["type"], row["role"]) != ("message", "assistant")
            or row["delta"] is not True or type(row["content"]) is not str
        ):
            _fail()
        output.append(row["content"])
    text = "".join(output)
    if not text:
        _fail()
    return text, _usage(terminal["stats"], tool_count=True)


def decode_output(stdout, profile):
    try:
        lines = stdout.decode("utf-8").splitlines()
        if len(lines) > 1024:
            _fail()
        rows = [
            json.loads(line, object_pairs_hook=_unique, parse_constant=lambda unused: _fail())
            for line in lines
        ]
    except (UnicodeError, ValueError, RecursionError):
        raise NativeError("invalid_native_output") from None
    if profile.provider == "codex":
        return _codex(rows)
    return _gemini(rows, profile.model_id)
