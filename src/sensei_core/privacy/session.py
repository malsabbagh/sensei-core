"""Task-local projection of bounded JSON data and text."""

import math
import os
import re
import secrets
import threading
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field

from . import (
    _ACTIONS,
    _FIELDS,
    _MATCHERS,
    _MINIMUM,
    _REFERENCE,
    _REPORT,
    PrivacyError,
    _action,
    _Budget,
    validate_policy,
)

# These shapes apply only to P2 projections. P1 remains a reproducible baseline.
_WORD = r"[^\W\d_]+(?:[\u0300-\u036f'’-][^\W\d_]*)*"
_LABELED = re.compile(
    rf"\b(?:full name|contact|nom|nombre)\s*[:=]\s*({_WORD}(?:[ \t]+{_WORD})+)",
    re.IGNORECASE,
)
_ATTRIBUTED = re.compile(
    rf"\b(?:(?P<greeting>hello|hi|dear|hola|bonjour|salut)|arrived from|sent by|written by|message from)"
    rf",?[ \t]+(?P<first>{_WORD})[ \t]+(?P<second>{_WORD})(?=[ \t!,.?\r\n]|$)",
    re.IGNORECASE,
)
_TEAM_UNITS = frozenset({
    "build", "engineering", "infrastructure", "operations", "platform", "release", "security", "support", "testing",
})
_EMAIL = re.compile(
    r"(?<![\w\u0300-\u036f.+%-])[\w\u0300-\u036f.+%-]{1,64}@[\w.-]{1,190}\.[a-z]{2,63}\b",
    re.IGNORECASE,
)
_RESTRICTED = re.compile(
    r"""(?:^|[\s/\\'"])\.(?:env|git|ssh|aws)(?=$|[\s./\\'"])""", re.IGNORECASE
)
_LABEL = re.compile(r"\[SENSEI-(?:MASK|[0-9a-f]{32}-[1-9][0-9]{0,3})\]", re.IGNORECASE)
_MASK = "[SENSEI-MASK]"
_STRUCTURED = _FIELDS | {
    "authorization": "access_token",
    "client_secret": "structured_secret",
    "cookie": "structured_secret",
    "id_token": "access_token",
    "refresh_token": "access_token",
    "session_token": "access_token",
    "set_cookie": "structured_secret",
    "ssh_private_key": "private_key",
}
_MAX_NODES = 4096
_MAX_DEPTH = 32
_MAX_CHARACTERS = 65536


@dataclass(frozen=True, slots=True)
class Finding:
    """A local recognizer span using Python string offsets."""

    category: str
    start: int
    end: int


Recognizer = Callable[[str], list[Finding] | tuple[Finding, ...]]


@dataclass
class _Pass:
    actions: dict[str, str]
    recognizer: Recognizer | None
    aliases: dict[tuple[str, str], str]
    nonce: str
    alias_characters: int
    found: set[str] = field(default_factory=set)
    treatments: list[str] = field(default_factory=list)
    budget: _Budget = field(default_factory=_Budget)
    # A recognizer cannot multiply the bounded input into unbounded findings.
    remaining_findings: int = _MAX_NODES
    lookalike: bool = False
    issued: dict[str, str] = field(default_factory=dict)

    def treatment(self, category: str) -> str:
        self.found.add(category)
        action = self.actions[category]
        self.treatments.append(action)
        return action

    def replace(self, category: str, value: object, action: str) -> str:
        if action != "pseudonymize" or type(value) is not str:
            return _MASK
        canonical = unicodedata.normalize("NFC", value)
        if category in {"email", "name"}:
            canonical = canonical.casefold()
        elif category == "phone" and _MATCHERS["phone"].fullmatch(canonical):
            canonical = "".join(str(unicodedata.decimal(c)) for c in canonical if c.isdecimal())
        key = (category, canonical)
        if key not in self.aliases:
            if len(self.aliases) >= _MAX_NODES or self.alias_characters + len(canonical) > _MAX_CHARACTERS:
                raise PrivacyError("session_capacity")
            self.alias_characters += len(canonical)
            self.aliases[key] = f"[SENSEI-{self.nonce}-{len(self.aliases) + 1}]"
        return self.aliases[key]


def _actions(policy):
    if policy is None:
        return _MINIMUM.copy()
    validate_policy(policy)
    return _MINIMUM | policy["overrides"]


def _local_findings(value: str, recognizer: Recognizer) -> list[Finding] | tuple[Finding, ...]:
    try:
        result = recognizer(value)
    except Exception:  # noqa: BLE001, S110 - Discard recognizer details before reporting failure.
        pass
    else:
        return result
    raise PrivacyError("recognizer_failed")


def _team_greeting(value: str, match: re.Match) -> bool:
    # A line-opening salutation to a named function is evidence of a group
    # addressee. Leave arbitrary Team surnames and sender attributions eligible.
    if (
        match["greeting"] is None
        or match["first"].casefold() not in _TEAM_UNITS
        or match["second"].casefold() != "team"
        or value[match.end():match.end() + 1] not in (",", "!")
    ):
        return False
    start = match.start()
    while start and value[start - 1] in " \t":
        start -= 1
    return start == 0 or value[start - 1] in "\r\n"


def _find_text(value: str, state: _Pass, *, code: bool) -> list[Finding]:
    found = []
    for category, pattern in _MATCHERS.items():
        if category in {"name", "email", "restricted_path"}:
            continue
        if category == "structured_secret":
            if pattern.search(value) and not (code and _REFERENCE.fullmatch(value)):
                # Assignments may contain quoted or multiline values.
                found.append(Finding(category, 0, len(value)))
        else:
            found.extend(Finding(category, *match.span()) for match in pattern.finditer(value))
    found.extend(Finding("name", *match.span(1)) for match in _LABELED.finditer(value))
    found.extend(
        Finding("name", match.start("first"), match.end("second"))
        for match in _ATTRIBUTED.finditer(value)
        if match["first"][0].isupper() and match["second"][0].isupper() and not _team_greeting(value, match)
    )
    found.extend(Finding("email", *match.span()) for match in _EMAIL.finditer(value))
    found.extend(Finding("restricted_path", *match.span()) for match in _RESTRICTED.finditer(value))
    if state.recognizer is not None and value:
        extra = _local_findings(value, state.recognizer)
        if type(extra) not in (list, tuple) or len(extra) > state.remaining_findings:
            raise PrivacyError("recognizer_invalid_output")
        for item in extra:
            if (
                type(item) is not Finding
                or type(item.category) is not str
                or item.category not in _MINIMUM
                or type(item.start) is not int
                or type(item.end) is not int
                or not 0 <= item.start < item.end <= len(value)
            ):
                raise PrivacyError("recognizer_invalid_output")
        found.extend(extra)
    state.remaining_findings -= len(found)
    if state.remaining_findings < 0:
        raise PrivacyError("findings_capacity")
    return found


def _text(value: str, state: _Pass, *, emit: bool, code: bool) -> str:
    state.budget.characters -= len(value)
    if state.budget.characters < 0:
        raise PrivacyError("input_capacity")
    if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
        raise PrivacyError("invalid_input")

    edits = [
        (finding.start, finding.end, state.treatment(finding.category), finding.category)
        for finding in _find_text(value, state, code=code)
    ]
    reserved = [
        (match.start(), match.end(), "mask", "")
        for match in _LABEL.finditer(value) if match.group() not in state.issued
    ]
    state.lookalike |= bool(reserved)
    if not emit or not (edits or reserved):
        return value

    # Merge overlaps so conflicting recognizers cannot expose a surviving tail.
    # Distinct spans that merely touch remain separate.
    merged = []
    for start, end, action, category in sorted(edits + reserved):
        if merged and start < merged[-1][1]:
            prior_start, prior_end, prior_action, _ = merged[-1]
            if (start, end, action, category) == merged[-1]:
                continue
            strongest = "block" if "block" in (action, prior_action) else "mask"
            merged[-1] = (prior_start, max(end, prior_end), strongest, "")
        else:
            merged.append((start, end, action, category))

    parts = []
    offset = 0
    for start, end, action, category in merged:
        parts.extend((value[offset:start], state.replace(category, value[start:end], action)))
        offset = end
    parts.append(value[offset:])
    return "".join(parts)


def _walk(value: object, state: _Pass, *, emit: bool, depth: int = 0, code=False):
    state.budget.nodes -= 1
    if state.budget.nodes < 0 or depth > _MAX_DEPTH:
        raise PrivacyError("input_capacity")
    if type(value) is str:
        return _text(value, state, emit=emit, code=code)
    if type(value) is list:
        if len(value) > state.budget.nodes:
            raise PrivacyError("input_capacity")
        items = [_walk(item, state, emit=emit, depth=depth + 1) for item in value]
        return items if emit else value
    if type(value) is dict:
        if len(value) * 2 > state.budget.nodes:
            raise PrivacyError("input_capacity")
        if any(type(key) is not str for key in value):
            raise PrivacyError("invalid_input")
        split = {"email_local", "email_domain"} <= value.keys()
        if split:
            local, domain = value["email_local"], value["email_domain"]
            if type(local) is not str or type(domain) is not str:
                raise PrivacyError("unsupported_split_email")
            # Bound interpolation and matching before the full tree walk.
            if len(local) > 64 or len(domain) > 254:
                raise PrivacyError("unsupported_split_email")
            combined = f"{local}@{domain}"
            if _LABEL.fullmatch(local) or _LABEL.fullmatch(domain):
                email_action = max(state.treatment("email"), "mask", key=_ACTIONS.index)
            else:
                if not _EMAIL.fullmatch(combined):
                    raise PrivacyError("unsupported_split_email")
                email_action = state.treatment("email")
        projected = {}
        for key, item in value.items():
            new_key = _walk(key, state, emit=emit, depth=depth + 1)
            category = _STRUCTURED.get(key.casefold().replace("-", "_"))
            is_split = split and key in {"email_local", "email_domain"}
            action = None
            issued = type(item) is str and category and state.issued.get(item) == category
            if category and item is not None and not (type(item) is str and not item) and not issued:
                action = state.treatment(category)
            prior = len(state.treatments)
            # Inspect inside opaque fields too, preserving any nested block.
            new_item = _walk(
                item, state, emit=emit and not (is_split or action),
                depth=depth + 1, code=key == "code",
            )
            if emit:
                if is_split:
                    new_item = (
                        state.replace("email", combined, email_action)
                        if key == "email_local" else _MASK
                    )
                elif action:
                    action = max([action, *state.treatments[prior:]], key=_ACTIONS.index)
                    # Invalid labels must not become aliases for injected text.
                    new_item = (
                        _MASK if type(item) is str and _LABEL.search(item)
                        else state.replace(category, item, action)
                    )
                if new_key in projected:
                    raise PrivacyError("projection_key_collision")
                projected[new_key] = new_item
        return projected if emit else value
    if (
        value is None
        or type(value) is bool
        or type(value) is int and value.bit_length() <= 4096
        or type(value) is float and math.isfinite(value)
    ):
        return value
    raise PrivacyError("invalid_input")


class PrivacySession:
    """Single-use task scope. Enter before scanning or projecting any data."""

    def __init__(
        self, *, policy: dict | None = None,
        recognizer: Recognizer | None = None, require_recognizer: bool = False,
    ):
        if type(require_recognizer) is not bool:
            raise PrivacyError("invalid_recognizer_requirement")
        if recognizer is not None and not callable(recognizer):
            raise PrivacyError("recognizer_invalid")
        if require_recognizer and recognizer is None:
            raise PrivacyError("recognizer_unavailable")
        try:
            self._actions = _actions(policy)
        except PrivacyError:
            self._actions = None
        if self._actions is None:
            raise PrivacyError("invalid_policy")
        self._recognizer = recognizer
        self._nonce = ""
        self._aliases = {}
        self._alias_characters = 0
        self._owner = None
        self._closed = False
        self._busy = False

    def __enter__(self):
        if self._closed or self._owner is not None:
            raise PrivacyError("session_unavailable")
        self._nonce = secrets.token_hex(16)
        self._owner = (os.getpid(), threading.current_thread())
        return self

    def __exit__(self, *args):
        self.close()

    def __reduce__(self):
        raise PrivacyError("session_serialization_unsupported")

    def _available(self):
        if self._closed or self._owner != (os.getpid(), threading.current_thread()):
            raise PrivacyError("session_unavailable")
        if self._busy:
            raise PrivacyError("session_reentrant")

    def close(self):
        if self._closed:
            return
        if self._owner is not None:
            self._available()
        self._aliases.clear()
        self._alias_characters = 0
        self._nonce = ""
        self._recognizer = None
        self._owner = None
        self._closed = True

    def _run(self, value, *, native_action, emit, finalize=None, verify_issued=False):
        self._available()
        if not _action(native_action):
            raise PrivacyError("invalid_native_action")
        if emit and native_action != "continue":
            raise PrivacyError("native_treatment_required")
        self._busy = True
        try:
            state = _Pass(
                self._actions, self._recognizer, self._aliases.copy(),
                self._nonce, self._alias_characters,
            )
            if verify_issued and not emit:
                state.issued = {alias: kind for (kind, _), alias in self._aliases.items()}
            result = _walk(value, state, emit=emit)
            action = max(
                [native_action, *(state.actions[category] for category in state.found)],
                key=_ACTIONS.index,
            )
            if emit:
                if action == "block":
                    raise PrivacyError("policy_block")
                if finalize is not None:
                    result = finalize(result)
                self._aliases = state.aliases
                self._alias_characters = state.alias_characters
            return result, action, sorted(state.found), state.lookalike
        finally:
            self._busy = False

    def scan(self, value, *, native_action: str = "continue") -> dict:
        """Return P1-shaped treatment metadata using the projection recognizers."""
        _, action, categories, _ = self._run(value, native_action=native_action, emit=False)
        return {"version": _REPORT, "action": action, "categories": categories}

    def sanitize(self, value, *, native_action: str = "continue"):
        """Return a new, sanitized JSON value or raise without a partial projection."""
        return self._run(value, native_action=native_action, emit=True)[0]

    def require_clean(self, value, *, policy=None, native_action: str = "continue") -> None:
        """Check final data against this live task, recognizing only its exact aliases."""
        self._available()
        if policy is not None and _actions(policy) != self._actions:
            raise PrivacyError("policy_changed")
        _, action, _, lookalike = self._run(
            value, native_action=native_action, emit=False, verify_issued=True,
        )
        if action != "continue" or lookalike:
            raise PrivacyError("clean_value_required")


def require_clean(
    value, *, policy: dict | None = None, native_action: str = "continue",
    recognizer: Recognizer | None = None, require_recognizer: bool = False,
) -> None:
    """Screen a bounded value which must remain byte- or identity-equivalent."""
    with PrivacySession(
        policy=policy, recognizer=recognizer, require_recognizer=require_recognizer,
    ) as session:
        _, action, _, lookalike = session._run(value, native_action=native_action, emit=False)
        if action != "continue" or lookalike:
            raise PrivacyError("clean_value_required")
