"""Offline privacy assessment and task-scoped projections."""

import json
import math
import re
from dataclasses import dataclass
from importlib.resources import files

__all__ = [
    "Attachment", "Boundary", "BoundaryReceipt", "DispatchResult", "Finding",
    "NativeWorkspace", "Prepared", "PrivacyError", "PrivacySession", "add_cli", "assess", "cases",
    "require_clean", "validate_policy", "validate_report",
]

_POLICY = "sensei.privacy/1"
_REPORT = "sensei.privacy-report/1"
_ACTIONS = ("continue", "pseudonymize", "mask", "block")
_MINIMUM = {
    "name": "pseudonymize",
    "address": "mask",
    "email": "pseudonymize",
    "phone": "pseudonymize",
    "identifier": "mask",
    "access_token": "mask",
    "private_key": "block",
    "structured_secret": "mask",
    "proprietary": "block",
    "restricted_path": "block",
}
_PATTERNS = {
    "name": r"\b(?:full name|contact|nom|nombre)\s*[:=]\s*[^\W\d_]+\s+[^\W\d_]+",
    "address": (
        r"\b\d{1,6}\s+(?:\w+\s+){1,4}(?:road|street|lane|avenue|rd|st)\b"
        r"|\b(?:calle|avenida|plaza|paseo|camino)(?:[ \t]+[^\W\d_]+){1,5},?[ \t]+\d{1,6}\b"
    ),
    "email": r"(?<![\w.+%-])[\w.+%-]{1,64}@[\w.-]{1,190}\.[a-z]{2,63}\b",
    "phone": r"(?<!\w)(?:\+\d{1,3}[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}\b",
    "identifier": r"\b\d{3}-\d{2}-\d{4}\b",
    "access_token": r"\b(?:bearer\s+[\w.~+/=-]{8,}|gh[pousr]_[a-z0-9]{20,})",
    "private_key": r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----",
    "structured_secret": r"\b(?:password|secret|api[_-]?key)\s*[:=]\s*\S+",
    "proprietary": r"\bINTERNAL-[A-Z]{3}-\d{4}\b",
    "restricted_path": r"(?:^|[\s/\\])\.(?:env|git|ssh|aws)(?=$|[\s./\\])",
}
_MATCHERS = {k: re.compile(v, re.IGNORECASE) for k, v in _PATTERNS.items()}
# Require a salutation, two name-like words and a boundary. Avoid classifying
# ordinary capitalized titles as names just because they have two words.
_SALUTATION = re.compile(
    r"\b(?:hello|hi|dear|hola|bonjour|salut),?[ \t]+"
    r"([^\W\d_]+(?:[-'’][^\W\d_]+)*)[ \t]+([^\W\d_]+(?:[-'’][^\W\d_]+)*)"
    r"(?=[!,.?\r\n]|$)",
    re.IGNORECASE,
)
# Exempt only a whole reference assignment in an explicit code field.
# A default argument, literal value, trailing statement or log remains sensitive.
_ENV_KEY = r"""(?:'[A-Z_][A-Z0-9_]{0,95}'|"[A-Z_][A-Z0-9_]{0,95}")"""
_REFERENCE = re.compile(
    r"[ \t]*(?:password|secret|api_?key)[ \t]*=[ \t]*os\."
    rf"(?:getenv\({_ENV_KEY}\)|environ\[{_ENV_KEY}\])[ \t]*"
)
_FIELDS = {
    "password": "structured_secret",
    "api_key": "structured_secret",
    "secret": "structured_secret",
    "access_token": "access_token",
    "private_key": "private_key",
    "full_name": "name",
    "address": "address",
    "national_id": "identifier",
    "phone": "phone",
    "email": "email",
}


class PrivacyError(ValueError):
    """Fixed diagnostics only. Do not interpolate packet or policy data."""


def cases(*, suite: str = "baseline") -> list[dict]:
    """Read one versioned synthetic corpus without changing the original baseline."""
    if type(suite) is not str or suite not in ("baseline", "challenge"):
        raise PrivacyError("unknown privacy suite")
    filename = "cases.json" if suite == "baseline" else "challenge.json"
    return json.loads(files(__package__).joinpath(filename).read_bytes())


def _action(value: object) -> bool:
    return type(value) is str and value in _ACTIONS


def validate_policy(policy: dict) -> None:
    """Accept only known versions and category-specific tightening."""
    if (
        type(policy) is not dict
        or len(policy) != 2
        or any(type(k) is not str for k in policy)
        or policy.keys() != {"version", "overrides"}
        or type(policy["version"]) is not str
        or policy["version"] != _POLICY
        or type(policy["overrides"]) is not dict
        or len(policy["overrides"]) > len(_MINIMUM)
    ):
        raise PrivacyError("unsupported privacy policy")
    for category, action in policy["overrides"].items():
        if (
            type(category) is not str
            or category not in _MINIMUM
            or not _action(action)
            or _ACTIONS.index(action) < _ACTIONS.index(_MINIMUM[category])
        ):
            raise PrivacyError("unsafe privacy override")


def validate_report(report: dict) -> None:
    """Reject extensible or inconsistent metadata before exporting a report."""
    if (
        type(report) is not dict
        or len(report) != 3
        or any(type(k) is not str for k in report)
        or report.keys() != {"version", "categories", "action"}
        or type(report["version"]) is not str
        or report["version"] != _REPORT
        or not _action(report["action"])
    ):
        raise PrivacyError("invalid privacy report")
    labels = report["categories"]
    if (
        type(labels) is not list
        or len(labels) > len(_MINIMUM)
        or any(type(k) is not str or k not in _MINIMUM for k in labels)
        or labels != sorted(set(labels))
        or any(_ACTIONS.index(report["action"]) < _ACTIONS.index(_MINIMUM[k]) for k in labels)
    ):
        raise PrivacyError("invalid privacy report")


@dataclass
class _Budget:
    nodes: int = 4096
    characters: int = 65536


def _inspect(
    value: object, found: set[str], budget: _Budget, depth: int = 0, *, code=False
) -> None:
    budget.nodes -= 1
    if budget.nodes < 0:
        raise PrivacyError("privacy input too large")
    if depth > 32:
        raise PrivacyError("privacy input too deep")
    if type(value) is str:
        budget.characters -= len(value)
        if budget.characters < 0:
            raise PrivacyError("privacy input too large")
        for category, pattern in _MATCHERS.items():
            if category == "structured_secret" and code and _REFERENCE.fullmatch(value):
                continue
            if pattern.search(value):
                found.add(category)
        for match in _SALUTATION.finditer(value):
            if all(word[0].isupper() for word in match.groups()):
                found.add("name")
                break
    elif type(value) is list:
        for item in value:
            _inspect(item, found, budget, depth + 1)
    elif type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise PrivacyError("invalid privacy input")
            _inspect(key, found, budget, depth + 1)
            category = _FIELDS.get(key.casefold().replace("-", "_"))
            if category and item is not None and (type(item) is not str or item):
                found.add(category)
            _inspect(item, found, budget, depth + 1, code=key == "code")
        if {"email_local", "email_domain"} <= value.keys():
            found.add("email")
    elif (
        type(value) is float
        and not math.isfinite(value)
        or value is not None
        and type(value) not in (bool, int, float)
    ):
        raise PrivacyError("invalid privacy input")


def assess(packet: dict, *, policy: dict | None = None, native_action: str = "continue") -> dict:
    """Report a minimum treatment. No returned action permits sending a packet."""
    if type(packet) is not dict or not _action(native_action):
        raise PrivacyError("invalid privacy input")
    actions = _MINIMUM.copy()
    if policy is not None:
        validate_policy(policy)
        for category, override in policy["overrides"].items():
            actions[category] = max(_MINIMUM[category], override, key=_ACTIONS.index)
    found: set[str] = set()
    _inspect(packet, found, _Budget())
    action = max([native_action, *(actions[k] for k in found)], key=_ACTIONS.index)
    return {"version": _REPORT, "action": action, "categories": sorted(found)}


def add_cli(commands):
    """Register offline privacy commands without importing the projection engine."""
    privacy = commands.add_parser("privacy", help="Screen or project a bounded stdin payload")
    operations = privacy.add_subparsers(dest="privacy_command", required=True)
    for name in ("scan", "sanitize"):
        operation = operations.add_parser(name)
        formats = operation.add_mutually_exclusive_group()
        formats.add_argument("--json", dest="input_format", action="store_const", const="json")
        formats.add_argument("--text", dest="input_format", action="store_const", const="text")
        operation.set_defaults(input_format="json", handler=_run_cli)


def _run_cli(args):
    from ._cli import run

    return run(args)


def __getattr__(name):
    if name in {"Finding", "PrivacySession", "require_clean"}:
        from . import session

        return getattr(session, name)
    if name in {"Attachment", "Boundary", "BoundaryReceipt", "DispatchResult", "NativeWorkspace", "Prepared"}:
        from . import boundary

        return getattr(boundary, name)
    raise AttributeError(name)
