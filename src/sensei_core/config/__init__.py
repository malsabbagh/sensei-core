"""Resolve local plan settings without opening a credential or authorizing execution."""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

_MAX_BYTES = 65536
_MAX_ROOTS = 64
_REF = re.compile(r"[a-zA-Z][a-zA-Z0-9_.-]{0,95}")
_ROUTE = {"provider", "endpoint_ref", "credential_ref"}
_LIMITS = {"budget_units", "read_roots", "allow_network", "privacy"}
_KEYS = _ROUTE | _LIMITS | {"state_root"}


class ConfigError(ValueError):
    """Safe public failure code."""


@dataclass(frozen=True, repr=False)
class Plan:
    """Private immutable settings for one plan. Serialize only explain()."""

    provider: str | None
    endpoint_ref: str | None
    credential_ref: str | None
    state_root: Path | None
    read_roots: tuple[Path, ...]
    budget_units: int
    allow_network: bool
    privacy: str
    sources: tuple[tuple[str, tuple[str, ...]], ...]

    def explain(self):
        values = {
            "provider": self.provider,
            "endpoint_ref": self.endpoint_ref,
            "credential_ref": self.credential_ref,
            "state_root": str(self.state_root) if self.state_root else None,
            "read_roots": [str(root) for root in self.read_roots],
            "budget_units": self.budget_units,
            "allow_network": self.allow_network,
            "privacy": self.privacy,
        }
        encoded = json.dumps(
            {"version": 1, "settings": values}, sort_keys=True, separators=(",", ":")
        ).encode()
        for key in _ROUTE | {"state_root"}:
            values[key] = "configured" if values[key] else "unset"
        values["read_roots"] = len(self.read_roots)
        return {
            "version": 1,
            "digest": hashlib.sha256(encoded).hexdigest(),
            "effective": values,
            "sources": {k: list(v) for k, v in self.sources},
        }


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ConfigError("duplicate_setting")
    return obj


def _parse(raw):
    try:
        if not isinstance(raw, str) or len(raw.encode("utf-8")) > _MAX_BYTES:
            raise ConfigError("invalid_document")
        settings = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(settings, dict):
            raise ConfigError("invalid_document")
        return settings
    except ConfigError:
        raise
    except (ValueError, RecursionError):
        raise ConfigError("invalid_document") from None


def _path(value, origin):
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 4096
        or any(ord(c) < 32 for c in value)
    ):
        raise ConfigError("invalid_path")
    try:
        value.encode("utf-8")
        return (origin / value).resolve()
    except (OSError, RuntimeError, ValueError):
        raise ConfigError("invalid_path") from None


def _load(filename, base):
    if not isinstance(filename, (str, Path)):
        raise ConfigError("invalid_path")
    path = _path(str(filename), base)
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise ConfigError("invalid_document")
        with path.open("rb") as stream:
            raw = stream.read(_MAX_BYTES + 1)
        return _parse(raw.decode("utf-8")), path.parent
    except (OSError, UnicodeError):
        raise ConfigError("unreadable_document") from None


def _minimal(roots):
    unique = set(roots)
    return tuple(sorted(r for r in unique if not any(p in unique for p in r.parents)))


def _intersect(left, right):
    """Keep the narrower directory for every overlapping pair."""
    return _minimal(
        child
        for a in left
        for b in right
        for child, parent in ((a, b), (b, a))
        if child.is_relative_to(parent)
    )


def _validate(settings, source, origin, trusted_project):
    if not isinstance(settings, dict) or not settings.keys() <= _KEYS:
        raise ConfigError("unknown_setting")
    project_keys = _LIMITS | {"state_root"} if trusted_project else _LIMITS
    if source == "project" and settings.keys() - project_keys:
        raise ConfigError("project_authority")
    if source == "native" and settings.keys() - _LIMITS:
        raise ConfigError("invalid_native_policy")
    fields = settings.copy()
    for name in _ROUTE.intersection(fields):
        if not isinstance(fields[name], str) or not _REF.fullmatch(fields[name]):
            raise ConfigError("invalid_reference")
    if "state_root" in fields:
        fields["state_root"] = _path(fields["state_root"], origin)
    if "read_roots" in fields:
        roots = fields["read_roots"]
        if not isinstance(roots, list) or len(roots) > _MAX_ROOTS:
            raise ConfigError("invalid_scope")
        fields["read_roots"] = _minimal(_path(p, origin) for p in roots)
    if "budget_units" in fields:
        cap = fields["budget_units"]
        if type(cap) is not int or not 0 <= cap <= 2**53 - 1:
            raise ConfigError("invalid_budget")
    if "allow_network" in fields and type(fields["allow_network"]) is not bool:
        raise ConfigError("invalid_network_rule")
    if "privacy" in fields and fields["privacy"] not in ("standard", "strict"):
        raise ConfigError("invalid_privacy_rule")
    return fields


def _check_route(selected, fields):
    """Prevent implicit rebinding of aliases across operator layers."""
    if not fields.get("provider", selected["provider"]) and (
        "endpoint_ref" in fields or "credential_ref" in fields
    ):
        raise ConfigError("missing_provider")
    if (
        "provider" in fields
        and selected["provider"] not in (None, fields["provider"])
        and (selected["endpoint_ref"] or selected["credential_ref"])
    ):
        raise ConfigError("provider_conflict")
    if (
        "endpoint_ref" in fields
        and fields["endpoint_ref"] != selected["endpoint_ref"]
        and selected["credential_ref"]
        and "credential_ref" not in fields
    ):
        raise ConfigError("endpoint_conflict")


def resolve(
    *,
    profile=None,
    project=None,
    trust_project=False,
    environment=None,
    invocation=None,
    native=None,
    base=None,
) -> Plan:
    """Resolve explicit inputs. Environment is opt-in for library callers."""
    if type(trust_project) is not bool:
        raise ConfigError("invalid_trust")
    try:
        base = Path.cwd() if base is None else _path(str(base), Path.cwd())
    except OSError:
        raise ConfigError("invalid_path") from None
    layers = []
    if profile is not None:
        layers.append(("profile", *_load(profile, base)))
    if project is not None:
        layers.append(("project", *_load(project, base)))
    if environment is not None and not isinstance(environment, Mapping):
        raise ConfigError("invalid_environment")
    if environment is not None and "SENSEI_CORE_SETTINGS" in environment:
        layers.append(("environment", _parse(environment["SENSEI_CORE_SETTINGS"]), base))
    if invocation is not None:
        layers.append(("invocation", invocation, base))
    if native is not None:
        layers.append(("native", native, base))

    selected = dict.fromkeys(_KEYS)
    sources = {k: [] for k in sorted(_KEYS)}
    for source, data, origin in layers:
        fields = _validate(data, source, origin, trust_project)
        _check_route(selected, fields)
        for key, value in fields.items():
            previous = selected[key]
            if key in _LIMITS:
                sources[key].append(source)
                if previous is not None:
                    if key == "read_roots":
                        value = _intersect(previous, value)
                    elif key == "privacy":
                        value = "strict" if "strict" in (previous, value) else "standard"
                    else:
                        value = min(previous, value)
            else:
                sources[key] = [source]
            selected[key] = value

    for name, fallback in (
        ("read_roots", ()),
        ("allow_network", False),
        ("budget_units", 0),
        ("privacy", "standard"),
    ):
        if name != "privacy" and not set(sources[name]) - {"project", "native"}:
            selected[name] = fallback
            sources[name].insert(0, "default")
        elif selected[name] is None:
            selected[name] = fallback
    return Plan(**selected, sources=tuple((k, tuple(v or ["default"])) for k, v in sources.items()))


def _explain(args):
    try:
        plan = resolve(
            profile=args.profile,
            project=args.project,
            trust_project=args.trust_project,
            environment=os.environ,
            invocation=_parse(args.settings) if args.settings is not None else None,
        )
    except ConfigError as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        return 1
    print(json.dumps(plan.explain(), sort_keys=True))
    return 0


class _SingleSource(argparse.Action):
    """Repeated flags must not discard the earlier source or its restrictions."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("duplicate configuration source")
        setattr(namespace, self.dest, values)


def add_cli(commands):
    config = commands.add_parser("config", help="Inspect plan settings")
    explain = config.add_subparsers(required=True).add_parser("explain")
    explain.add_argument("--json", action="store_true", required=True)
    explain.add_argument("--profile", action=_SingleSource, help="Operator profile JSON")
    explain.add_argument("--project", action=_SingleSource, help="Repository suggestions JSON")
    explain.add_argument("--trust-project", action="store_true", help="Allow a project state path")
    explain.add_argument(
        "--settings", action=_SingleSource, help="Explicit settings JSON, references only"
    )
    explain.set_defaults(handler=_explain)
