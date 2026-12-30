"""P1 offline classification for synthetic comparison. Never authorizes dispatch."""

import json
import re
from importlib.resources import files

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
    "address": r"\b\d{1,6}\s+(?:\w+\s+){1,4}(?:road|street|lane|avenue|rd|st)\b",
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


def cases() -> list[dict]:
    """Read a fresh copy of the labeled, synthetic corpus."""
    return json.loads(files(__package__).joinpath("cases.json").read_bytes())


def _action(value: object) -> bool:
    return type(value) is str and value in _ACTIONS


def validate_policy(policy: dict) -> None:
    """Accept only known versions and category-specific tightening."""
    if (
        type(policy) is not dict
        or any(type(k) is not str for k in policy)
        or policy.keys() != {"version", "overrides"}
        or type(policy["version"]) is not str
        or policy["version"] != _POLICY
        or type(policy["overrides"]) is not dict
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


def _inspect(value: object, found: set[str], depth: int = 0) -> None:
    if depth > 32:
        raise PrivacyError("privacy input too deep")
    if type(value) is str:
        found.update(k for k, pattern in _MATCHERS.items() if pattern.search(value))
    elif type(value) is list:
        for item in value:
            _inspect(item, found, depth + 1)
    elif type(value) is dict:
        if any(type(k) is not str for k in value):
            raise PrivacyError("invalid privacy input")
        if {"email_local", "email_domain"} <= value.keys():
            found.add("email")
        for key, item in value.items():
            _inspect(key, found, depth + 1)
            category = _FIELDS.get(key.casefold().replace("-", "_"))
            if category and item is not None and (type(item) is not str or item):
                found.add(category)
            _inspect(item, found, depth + 1)
    elif value is not None and type(value) not in (bool, int, float):
        raise PrivacyError("invalid privacy input")


def assess(packet: dict, *, policy: dict | None = None, native_action: str = "continue") -> dict:
    """Report a minimum treatment. No returned action permits sending a packet."""
    if type(packet) is not dict or not _action(native_action):
        raise PrivacyError("invalid privacy input")
    actions = _MINIMUM
    if policy is not None:
        validate_policy(policy)
        actions = _MINIMUM | policy["overrides"]
    found: set[str] = set()
    _inspect(packet, found)
    action = max([native_action, *(actions[k] for k in found)], key=_ACTIONS.index)
    return {"version": _REPORT, "action": action, "categories": sorted(found)}
