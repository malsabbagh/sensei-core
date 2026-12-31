"""Immutable local inputs and safe, payload-free packing reports."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from hashlib import sha256

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_SHA256 = re.compile(r"[a-f0-9]{64}")
QUALITIES = ("verified", "missing", "inaccessible", "ambiguous", "stale", "unsupported")


class PackingError(ValueError):
    """Fixed error code suitable for local operator diagnostics."""


class WireCapacity(PackingError):
    """Host filter refused a measurement solely because of its exact wire capacity."""

    def __init__(self):
        super().__init__("wire_budget")


def require(condition, reason="invalid_input"):
    if not condition:
        raise PackingError(reason)


def is_id(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def is_digest(value):
    return type(value) is str and _SHA256.fullmatch(value) is not None


def is_count(value):
    return type(value) is int and 0 <= value < 2**53


def is_tuple(value, check):
    return type(value) is tuple and all(check(item) for item in value)


def unique_ids(value):
    return is_tuple(value, is_id) and len(value) == len(set(value))


@dataclass(frozen=True)
class Evidence:
    id: str
    body: bytes | None = field(default=None, repr=False)
    quality: str = "verified"
    kind: str = "file"
    expected_sha256: str | None = None
    digest: str | None = field(init=False)

    def __post_init__(self):
        require(is_id(self.id) and self.quality in QUALITIES)
        require(self.kind in ("file", "new_target", "fact"))
        require(self.expected_sha256 is None or is_digest(self.expected_sha256))
        if self.quality == "verified":
            require(type(self.body) is bytes and (self.kind != "new_target" or bool(self.body)))
            digest = sha256(self.body).hexdigest()
        else:
            require(self.body is None)
            digest = None
        object.__setattr__(self, "digest", digest)

    @property
    def status(self):
        if (
            self.quality == "verified"
            and self.expected_sha256 is not None
            and self.digest != self.expected_sha256
        ):
            return "stale"
        return self.quality


@dataclass(frozen=True)
class Obligation:
    id: str
    evidence_ids: tuple[str, ...]
    kind: str = "evidence"
    required: bool = True
    contradicted: bool = False

    def __post_init__(self):
        require(is_id(self.id) and unique_ids(self.evidence_ids))
        require(self.kind in ("evidence", "policy", "existing_fix"))
        require(type(self.required) is bool and type(self.contradicted) is bool)
        require(not self.contradicted or (self.kind == "policy" and self.required))


@dataclass(frozen=True)
class StageLimits:
    raw_bytes: int
    per_item_bytes: int
    wire_bytes: int
    route_source_bytes: int | None = None
    route_wire_bytes: int | None = None
    route_input_tokens: int | None = None

    def __post_init__(self):
        require(all(is_count(n) for n in (self.raw_bytes, self.per_item_bytes, self.wire_bytes)))
        require(all(n is None or is_count(n) for n in (
            self.route_source_bytes, self.route_wire_bytes, self.route_input_tokens,
        )))


@dataclass(frozen=True, repr=False)
class StageData:
    """Exact host components. None means the component is still unknown."""

    plan: bytes | None = b""
    schemas: bytes | None = b""
    diagnostics: bytes | None = b""

    def __post_init__(self):
        require(all(value is None or type(value) is bytes for value in self.components))

    @property
    def components(self):
        return self.plan, self.schemas, self.diagnostics

    @property
    def complete(self):
        return None not in self.components

    @property
    def digests(self):
        return tuple(None if value is None else sha256(value).hexdigest()
                     for value in self.components)


@dataclass(frozen=True, repr=False)
class StageRequest:
    stage: str
    evidence: tuple[Evidence, ...]
    obligations: tuple[Obligation, ...]
    permitted_ids: tuple[str, ...]
    ranked_ids: tuple[str, ...]
    limits: StageLimits
    data: StageData = StageData()
    native_outcome: str = "continue"
    route: str | None = None

    def __post_init__(self):
        require(is_id(self.stage) and unique_ids(self.permitted_ids) and unique_ids(self.ranked_ids))
        require(is_tuple(self.evidence, lambda item: type(item) is Evidence))
        require(is_tuple(self.obligations, lambda item: type(item) is Obligation))
        require(len({item.id for item in self.evidence}) == len(self.evidence))
        require(len({item.id for item in self.obligations}) == len(self.obligations))
        require(type(self.limits) is StageLimits and type(self.data) is StageData)
        require(self.native_outcome in ("continue", "hold", "no_change"))
        require(self.route is None or is_id(self.route))
        permitted = frozenset(self.permitted_ids)
        require(all(item.body is None or item.id in permitted for item in self.evidence),
                "unpermitted_body")


@dataclass(frozen=True)
class SelectionRef:
    id: str
    sha256: str
    kind: str

    def __post_init__(self):
        require(is_id(self.id) and is_digest(self.sha256))
        require(self.kind in ("file", "new_target", "fact"))

    @classmethod
    def from_evidence(cls, item):
        return cls(item.id, item.digest, item.kind)


@dataclass(frozen=True, repr=False)
class StagePacket:
    """Passed to the host serializer with full, authorized evidence bodies."""

    stage: str
    items: tuple[Evidence, ...]
    data: StageData
    route: str | None


@dataclass(frozen=True)
class TokenEstimate:
    tokens: int
    estimator: str

    def __post_init__(self):
        require(is_count(self.tokens) and is_id(self.estimator), "invalid_token_estimate")


@dataclass(frozen=True)
class WireMeasurement:
    """Host's exact post-filter bytes and disjoint encoded overhead sizes."""

    wire: bytes = field(repr=False)
    framing_bytes: int = 0
    plan_bytes: int = 0
    schema_bytes: int = 0
    diagnostic_bytes: int = 0
    input_tokens: int | None = None
    estimate: TokenEstimate | None = None
    stable_bytes: bool = True

    def __post_init__(self):
        require(type(self.wire) is bytes and type(self.stable_bytes) is bool, "invalid_measurement")
        require(all(is_count(n) for n in self.overhead), "invalid_measurement")
        require(sum(self.overhead) <= len(self.wire), "invalid_measurement")
        require(self.input_tokens is None or is_count(self.input_tokens), "invalid_measurement")
        require(self.estimate is None or type(self.estimate) is TokenEstimate, "invalid_measurement")

    @property
    def overhead(self):
        return self.framing_bytes, self.plan_bytes, self.schema_bytes, self.diagnostic_bytes

    @property
    def sizes(self):
        return (len(self.wire), *self.overhead)


@dataclass(frozen=True)
class Reason:
    code: str
    evidence_id: str | None = None
    obligation_id: str | None = None


@dataclass(frozen=True)
class Coverage:
    obligation_id: str
    kind: str
    required: bool
    status: str
    evidence: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class _PreviewBinding:
    stage: str
    route: str | None
    selected: tuple[SelectionRef, ...]
    limits: StageLimits
    obligations: tuple[Obligation, ...]
    data_digests: tuple[str | None, ...]
    coverage: tuple[Coverage, ...]
    sizes: tuple[int, ...] | None
    wire_digest: str | None
    input_tokens: int | None


@dataclass(frozen=True)
class PackingResult:
    stage: str
    state: str
    selected: tuple[SelectionRef, ...]
    coverage: tuple[Coverage, ...]
    omissions: tuple[Reason, ...]
    reasons: tuple[Reason, ...]
    limits: StageLimits
    raw_bytes: int
    largest_item_bytes: int
    wire_sizes: tuple[int, ...] | None = None
    input_tokens: int | None = None
    estimate: TokenEstimate | None = None
    expansion_rounds: int = 0
    route: str | None = None
    wire: bytes | None = field(default=None, repr=False)
    _binding: _PreviewBinding | None = field(default=None, repr=False)
