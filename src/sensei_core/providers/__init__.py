"""Resolve explicitly selected, product-declared routes without probing."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import PurePath
from urllib.parse import urlsplit

from ..config import Plan

_VERSION = 1
_ALIAS = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,95}")
_HOST = re.compile(r"[a-z0-9]+(?:[.-][a-z0-9]+)*")
_MODES = ("api", "cli")
_LIMITS = {
    "timeout_seconds", "max_input_tokens", "max_output_tokens", "max_calls",
    "max_retries", "max_input_bytes", "max_output_bytes", "max_source_bytes",
}


class RouteError(ValueError):
    """A fixed diagnostic code with no input values."""


def _alias(value):
    if not isinstance(value, str) or not _ALIAS.fullmatch(value):
        raise RouteError("invalid_alias")
    return value


def _fields(value, required, optional=()):
    if not isinstance(value, dict) or not required <= value.keys() <= required | set(optional):
        raise RouteError("invalid_document")


def _numbered(document, required, optional=()):
    _fields(document, required | {"version"}, optional)
    if type(document["version"]) is not int or document["version"] != _VERSION:
        raise RouteError("unsupported_version")


def _limits(value):
    if not isinstance(value, dict) or not value.keys() <= _LIMITS or any(
        type(n) is not int or not 0 <= n < 2**53 for n in value.values()
    ):
        raise RouteError("invalid_limits")
    return tuple(sorted(value.items()))


def _literal(text, limit):
    if (
        not isinstance(text, str)
        or not 0 < len(text) <= limit
        or any(ord(c) < 32 or ord(c) > 126 for c in text)
    ):
        raise RouteError("invalid_identity")
    return text


def _origin(url):
    _literal(url, 2048)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise RouteError("invalid_endpoint") from None
    if (
        parts.scheme not in ("https", "http")
        or not parts.hostname
        or any(c in url for c in " @?#\\%")
        or not url.startswith(parts.scheme + "://")
        or parts.netloc.endswith(":")
    ):
        raise RouteError("invalid_endpoint")
    host = parts.hostname
    raw_host = f"[{host}]" if ":" in host else host
    original = raw_host + (f":{port}" if port is not None else "")
    if port == 0 or parts.netloc.lower() != original:
        raise RouteError("invalid_endpoint")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not _HOST.fullmatch(host):
            raise RouteError("invalid_endpoint") from None
        address = None
    if parts.scheme == "http" and (address is None or not address.is_loopback):
        raise RouteError("insecure_endpoint")
    if address and address.version == 6:
        host = "[" + address.compressed + "]"
    default_port = 443 if parts.scheme == "https" else 80
    suffix = f":{port}" if port is not None and port != default_port else ""
    return f"{parts.scheme}://{host}{suffix}"


def _executable(value):
    value = _literal(value, 4096)
    path = PurePath(value)
    if not path.is_absolute() or not path.name or ".." in path.parts or str(path) != value:
        raise RouteError("invalid_executable")
    return value


def _trusted_policies(origins, executables):
    if not all(isinstance(values, (tuple, frozenset, list, set)) for values in (origins, executables)):
        raise RouteError("invalid_policy")
    try:
        normalized = set()
        for value in origins:
            value = _literal(value, 2048)
            scheme, separator, authority = value.partition("://")
            if not separator or "/" in authority:
                raise RouteError("invalid_endpoint")
            normalized.add(_origin(scheme.lower() + separator + authority))
        return frozenset(normalized), frozenset(_executable(value) for value in executables)
    except RouteError:
        raise RouteError("invalid_policy") from None


@dataclass(frozen=True, repr=False)
class Profile:
    provider: str
    model: str
    mode: str
    model_id: str
    requires_network: bool
    reasoning: tuple[str, ...]
    schemas: bool
    tools: bool
    limits: tuple[tuple[str, int], ...]
    endpoint_ref: str | None
    endpoint_url: str | None
    endpoint_origin: str | None
    executable: str | None

    @property
    def key(self):
        return self.provider, self.model, self.mode, self.endpoint_ref

    def public_record(self):
        return {
            "provider": self.provider, "model": self.model, "mode": self.mode,
            "reasoning": list(self.reasoning), "schemas": self.schemas, "tools": self.tools,
            "limits": dict(self.limits), "requires_network": self.requires_network,
        }


def _profile(data):
    _fields(
        data, {"provider", "model", "mode", "requires_network", "reasoning",
               "schemas", "tools", "limits"}, {"model_id", "endpoint", "executable"},
    )
    provider, model = _alias(data["provider"]), _alias(data["model"])
    model_id = _literal(data.get("model_id", model), 256)
    if any(type(data[key]) is not bool for key in ("requires_network", "schemas", "tools")):
        raise RouteError("invalid_capability")
    if not isinstance(data["reasoning"], list):
        raise RouteError("invalid_capability")
    declared = tuple(sorted(_alias(level) for level in data["reasoning"]))
    if len(set(declared)) != len(declared):
        raise RouteError("invalid_capability")

    mode = data["mode"]
    endpoint_ref = endpoint_url = endpoint_origin = executable = None
    if mode == "api":
        if "executable" in data or not data["requires_network"]:
            raise RouteError("invalid_mode")
        endpoint = data.get("endpoint")
        _fields(endpoint, {"ref", "url"})
        endpoint_ref = _alias(endpoint["ref"])
        endpoint_url = endpoint["url"]
        endpoint_origin = _origin(endpoint_url)
    elif mode == "cli":
        if "endpoint" in data:
            raise RouteError("invalid_mode")
        if "executable" not in data:
            raise RouteError("missing_executable")
        executable = _executable(data["executable"])
    else:
        raise RouteError("invalid_mode")
    return Profile(
        provider, model, mode, model_id, data["requires_network"], declared, data["schemas"],
        data["tools"], _limits(data["limits"]), endpoint_ref, endpoint_url, endpoint_origin,
        executable,
    )


@dataclass(frozen=True, repr=False)
class Registry:
    profiles: tuple[Profile, ...]

    @classmethod
    def from_document(cls, document):
        _numbered(document, {"profiles"})
        if not isinstance(document["profiles"], list):
            raise RouteError("invalid_document")
        profiles = tuple(sorted(
            (_profile(item) for item in document["profiles"]),
            key=lambda profile: (*profile.key[:3], profile.endpoint_ref or ""),
        ))
        if len({profile.key for profile in profiles}) != len(profiles):
            raise RouteError("duplicate_profile")
        return cls(profiles)

    def list_models(self):
        public = []
        for profile in self.profiles:
            row = profile.public_record()
            if row not in public:
                public.append(row)
        return {"version": _VERSION, "models": public}


@dataclass(frozen=True)
class Selection:
    model: str
    mode: str
    reasoning: str | None
    schemas: bool
    tools: bool
    limits: tuple[tuple[str, int], ...]

    @classmethod
    def from_document(cls, document):
        _numbered(document, {"model", "mode"}, {"reasoning", "schemas", "tools", "limits"})
        if document["mode"] not in _MODES:
            raise RouteError("invalid_mode")
        for flag in ("schemas", "tools"):
            if type(document.get(flag, False)) is not bool:
                raise RouteError("invalid_capability")
        return cls(
            _alias(document["model"]), document["mode"],
            _alias(document["reasoning"]) if "reasoning" in document else None,
            document.get("schemas", False), document.get("tools", False),
            _limits(document.get("limits", {})),
        )

    def to_document(self):
        record = {
            "version": _VERSION, "model": self.model, "mode": self.mode,
            "schemas": self.schemas, "tools": self.tools, "limits": dict(self.limits),
        }
        if self.reasoning is not None:
            record["reasoning"] = self.reasoning
        return record


@dataclass(frozen=True, repr=False)
class Route:
    profile: Profile
    selection: Selection
    limits: tuple[tuple[str, int], ...]
    credential_ref: str | None
    sources: tuple[tuple[str, tuple[str, ...]], ...]

    def explain(self):
        return {
            "version": _VERSION,
            "profile": self.profile.public_record(),
            "selection": self.selection.to_document(),
            "limits": dict(self.limits),
            "destination": "approved_origin" if self.profile.mode == "api" else "declared_executable",
            "credential": "configured" if self.credential_ref else "unset",
            "sources": {key: list(values) for key, values in self.sources},
        }


def resolve_route(
    registry: Registry, plan: Plan, selection: Selection, *,
    trusted_origins=(), trusted_executables=(), selection_source="invocation",
) -> Route:
    """Pin a route under the host's existing restrictions without authorizing it."""
    if selection_source not in ("invocation", "profile", "native"):
        raise RouteError("invalid_source")
    trusted_origins, trusted_executables = _trusted_policies(trusted_origins, trusted_executables)
    selection = Selection.from_document(selection.to_document())
    if plan.provider is None:
        raise RouteError("missing_provider")
    if selection.mode == "api" and plan.endpoint_ref is None:
        raise RouteError("missing_endpoint")
    if selection.mode == "cli" and (plan.endpoint_ref or plan.credential_ref):
        raise RouteError("incompatible_mode")
    key = plan.provider, selection.model, selection.mode, plan.endpoint_ref
    profile = next((item for item in registry.profiles if item.key == key), None)
    if profile is None:
        raise RouteError("unknown_profile")
    if profile.mode == "api":
        origin = _origin(profile.endpoint_url)
        if profile.endpoint_origin != origin:
            raise RouteError("invalid_endpoint")
        if origin not in trusted_origins:
            raise RouteError("untrusted_origin")
    if profile.mode == "cli" and profile.executable not in trusted_executables:
        raise RouteError("untrusted_executable")
    if profile.requires_network and not plan.allow_network:
        raise RouteError("network_restricted")
    limits = dict(profile.limits)
    if (
        (selection.reasoning is not None and selection.reasoning not in profile.reasoning)
        or (selection.schemas and not profile.schemas)
        or (selection.tools and not profile.tools)
        or any(key not in limits or n > limits[key] for key, n in selection.limits)
    ):
        raise RouteError("incompatible_capability")
    limits.update(selection.limits)
    sources = tuple(
        (key, values) for key, values in plan.sources if key in {"provider", "endpoint_ref"}
    )
    return Route(
        profile, selection, tuple(sorted(limits.items())), plan.credential_ref,
        (*sources, ("selection", (selection_source,))),
    )


def add_cli(commands):
    from ._cli import add_cli as register

    register(commands)
