"""Normalize, reconcile and price immutable, redacted usage receipts."""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import ROUND_HALF_EVEN, Context, Decimal, localcontext

_VERSION = 1
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}")
_CURRENCY = re.compile(r"[A-Z]{3}")
_MONEY = re.compile(r"[0-9]{1,18}(?:\.[0-9]{1,24})?")
_CONTEXT = Context(prec=80, rounding=ROUND_HALF_EVEN)
_UNITS = ("input", "cached_input", "output", "reasoning")
_SOURCES = ("provider", "estimate", "subscription", "unavailable")
_OUTCOMES = ("confirmed", "unknown")


class UsageError(ValueError):
    """A fixed failure code suitable for a local diagnostic."""


def _fields(value, required, optional=()):
    if not isinstance(value, dict) or not required <= value.keys() <= required | set(optional):
        raise UsageError("invalid_document")


def _numbered(document, required, optional=()):
    _fields(document, required | {"version"}, optional)
    if type(document["version"]) is not int or document["version"] != _VERSION:
        raise UsageError("unsupported_version")


def _identity(text):
    if not isinstance(text, str) or not _ID.fullmatch(text):
        raise UsageError("invalid_identity")
    return text


def _currency(code):
    if not isinstance(code, str) or not _CURRENCY.fullmatch(code):
        raise UsageError("invalid_currency")
    return code


def _amount(value):
    if not isinstance(value, str) or not _MONEY.fullmatch(value):
        raise UsageError("invalid_amount")
    return Decimal(value)


def _counter(value):
    if type(value) is not int or not 0 <= value < 2**53:
        raise UsageError("invalid_counter")
    return value


def rounded_amount(amount: Decimal) -> str:
    """Round a display total once, in decimal, to six fractional places."""
    with localcontext(_CONTEXT):
        return format(amount.quantize(Decimal("0.000001")), "f")


@dataclass(frozen=True)
class Units:
    input: int | None = None
    cached_input: int | None = None
    output: int | None = None
    reasoning: int | None = None
    cached_in_input: bool | None = None
    reasoning_in_output: bool | None = None

    def __post_init__(self):
        for key in _UNITS:
            value = getattr(self, key)
            if value is not None:
                _counter(value)
        for total, subset, inclusive in (
            (self.input, self.cached_input, self.cached_in_input),
            (self.output, self.reasoning, self.reasoning_in_output),
        ):
            if inclusive is not None and type(inclusive) is not bool:
                raise UsageError("invalid_overlap")
            if inclusive is True and total is not None and subset is not None and subset > total:
                raise UsageError("invalid_overlap")

    @staticmethod
    def _ordinary(total, subset, inclusive):
        if total is None or inclusive is False or subset == 0:
            return total
        if inclusive is True and subset is not None:
            return total - subset
        return None

    def billable(self):
        return {
            "input": self._ordinary(self.input, self.cached_input, self.cached_in_input),
            "cached_input": self.cached_input,
            "output": self._ordinary(self.output, self.reasoning, self.reasoning_in_output),
            "reasoning": self.reasoning,
        }

    @classmethod
    def from_document(cls, document):
        _fields(document, set(), {*_UNITS, "cached_in_input", "reasoning_in_output"})
        return cls(**document)

    def to_document(self):
        return {
            key: getattr(self, key) for key in (*_UNITS, "cached_in_input", "reasoning_in_output")
            if getattr(self, key) is not None
        }


_ID_FIELDS = (
    "operation", "event", "request", "product", "stage", "task", "provider", "model",
)


@dataclass(frozen=True, repr=False)
class Receipt:
    operation: str
    event: str
    request: str
    product: str
    stage: str
    task: str
    provider: str
    model: str
    attempt: int
    occurred_ms: int
    observed_ms: int
    source: str
    outcome: str
    units: Units
    currency: str | None = None
    amount: Decimal | None = None
    rate_version: str | None = None
    corrects: str | None = None
    elapsed_ms: int | None = None

    def __post_init__(self):
        for key in _ID_FIELDS:
            _identity(getattr(self, key))
        if _counter(self.attempt) == 0:
            raise UsageError("invalid_attempt")
        if _counter(self.observed_ms) < _counter(self.occurred_ms):
            raise UsageError("invalid_timestamps")
        if self.source not in _SOURCES or self.outcome not in _OUTCOMES:
            raise UsageError("invalid_observation")
        if type(self.units) is not Units:
            raise UsageError("invalid_units")
        if self.currency is not None:
            _currency(self.currency)
        if self.amount is not None:
            if type(self.amount) is not Decimal or not self.amount.is_finite():
                raise UsageError("invalid_amount")
            exponent = self.amount.as_tuple().exponent
            if exponent < -24 or self.amount.adjusted() >= 18 or self.amount.is_signed():
                raise UsageError("invalid_amount")
            if self.currency is None or self.source != "provider":
                raise UsageError("invalid_charge")
        if self.source == "estimate":
            _identity(self.rate_version)
            _currency(self.currency)
        elif self.rate_version is not None:
            raise UsageError("invalid_rate_reference")
        if self.corrects is not None:
            _identity(self.corrects)
        if self.elapsed_ms is not None:
            _counter(self.elapsed_ms)

    @property
    def event_key(self):
        return self.operation, self.event

    @property
    def attempt_key(self):
        return self.operation, self.stage, self.attempt

    def _original(self):
        return (
            self.attempt_key, self.request, self.provider, self.model, self.product, self.task,
            self.occurred_ms,
        )

    @classmethod
    def from_document(cls, document):
        required = {*_ID_FIELDS, "attempt", "occurred_ms", "observed_ms", "source", "outcome", "units"}
        _numbered(document, required, {"currency", "amount", "rate_version", "corrects", "elapsed_ms"})
        data = {key: value for key, value in document.items() if key != "version"}
        if "amount" in data:
            data["amount"] = _amount(data["amount"])
        data["units"] = Units.from_document(data["units"])
        return cls(**data)

    def to_document(self):
        doc = {
            "version": _VERSION, **{key: getattr(self, key) for key in _ID_FIELDS},
            "attempt": self.attempt, "occurred_ms": self.occurred_ms, "observed_ms": self.observed_ms,
            "source": self.source, "outcome": self.outcome, "units": self.units.to_document(),
        }
        for key in ("currency", "rate_version", "corrects", "elapsed_ms"):
            value = getattr(self, key)
            if value is not None:
                doc[key] = value
        if self.amount is not None:
            doc["amount"] = format(self.amount, "f")
        return doc


def decode_receipts(document) -> tuple[Receipt, ...]:
    _numbered(document, {"receipts"})
    if not isinstance(document["receipts"], list):
        raise UsageError("invalid_document")
    return tuple(Receipt.from_document(row) for row in document["receipts"])


def encode_receipts(receipts):
    return {"version": _VERSION, "receipts": [receipt.to_document() for receipt in receipts]}


def reconcile(receipts) -> tuple[Receipt, ...]:
    """Return one effective observation per immutable paid attempt."""
    events = {}
    for receipt in receipts:
        if type(receipt) is not Receipt:
            raise UsageError("invalid_receipt")
        if events.setdefault(receipt.event_key, receipt) != receipt:
            raise UsageError("conflicting_event")
    roots, successors = [], {}
    attempts, requests = set(), set()
    for receipt in events.values():
        if receipt.corrects is None:
            request_key = receipt.provider, receipt.request
            if receipt.attempt_key in attempts or request_key in requests:
                raise UsageError("conflicting_attempt")
            attempts.add(receipt.attempt_key)
            requests.add(request_key)
            roots.append(receipt)
            continue
        predecessor_key = receipt.operation, receipt.corrects
        predecessor = events.get(predecessor_key)
        if predecessor is None:
            raise UsageError("missing_predecessor")
        if (
            predecessor._original() != receipt._original()
            or receipt.observed_ms < predecessor.observed_ms
            or predecessor_key in successors
        ):
            raise UsageError("conflicting_correction")
        successors[predecessor_key] = receipt
    effective, visited = [], 0
    for receipt in roots:
        visited += 1
        while receipt.event_key in successors:
            receipt = successors[receipt.event_key]
            visited += 1
        effective.append(receipt)
    if visited != len(events):
        raise UsageError("cyclic_correction")
    return tuple(sorted(effective, key=lambda row: (row.occurred_ms, row.operation, row.event)))


@dataclass(frozen=True)
class Rate:
    provider: str
    model: str
    version: str
    currency: str
    per_token: tuple[tuple[str, Decimal], ...]

    @classmethod
    def from_document(cls, document):
        _fields(document, {"provider", "model", "rate_version", "currency", "per_token"})
        _fields(document["per_token"], set(), _UNITS)
        return cls(
            _identity(document["provider"]), _identity(document["model"]),
            _identity(document["rate_version"]), _currency(document["currency"]),
            tuple(sorted((unit, _amount(rate)) for unit, rate in document["per_token"].items())),
        )

    @property
    def key(self):
        return self.provider, self.model, self.version, self.currency


@dataclass(frozen=True)
class PriceBook:
    rates: tuple[Rate, ...] = ()

    @classmethod
    def from_document(cls, document):
        _numbered(document, {"rates"})
        if not isinstance(document["rates"], list):
            raise UsageError("invalid_document")
        rates = tuple(Rate.from_document(rate) for rate in document["rates"])
        if len({rate.key for rate in rates}) != len(rates):
            raise UsageError("duplicate_rate")
        return cls(rates)


@dataclass(frozen=True)
class Cost:
    status: str
    currency: str | None
    amount: Decimal | None = None
    missing: tuple[str, ...] = ()


_EMPTY_PRICE_BOOK = PriceBook()


def price(receipt: Receipt, book: PriceBook = _EMPTY_PRICE_BOOK) -> Cost:
    """Price known disjoint units, retaining absent or uncertain components."""
    currency = receipt.currency
    if receipt.source == "subscription":
        return Cost("subscription", currency)
    if receipt.amount is not None:
        return Cost("measured", currency, receipt.amount)
    if receipt.outcome == "unknown":
        return Cost("unknown", currency, missing=("unknown_outcome",))
    if receipt.source != "estimate":
        return Cost("unknown", currency, missing=("missing_charge",))
    key = receipt.provider, receipt.model, receipt.rate_version, currency
    rate = next((rate for rate in book.rates if rate.key == key), None)
    if rate is None:
        return Cost("unknown", currency, missing=("missing_rate",))
    per_token = dict(rate.per_token)
    amounts, missing = [], []
    with localcontext(_CONTEXT):
        for unit, count in receipt.units.billable().items():
            unit_rate = per_token.get(unit)
            if count == 0 or unit_rate == 0:
                amounts.append(Decimal(0))
            elif count is None or unit_rate is None:
                missing.append(unit)
            else:
                amounts.append(count * unit_rate)
        amount = sum(amounts, Decimal(0)) if amounts else None
    status = "estimate" if not missing else "partial" if amounts else "unknown"
    return Cost(status, currency, amount, tuple(missing))


def add_cli(commands):
    from ._cli import add_cli as register

    register(commands)
