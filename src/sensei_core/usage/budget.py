"""Bounded reservations in an explicitly authorized, atomic product store."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from decimal import Decimal, localcontext
from typing import Protocol, TypeVar

from . import UsageError, _amount, _CONTEXT, _currency, _identity

_NUMERIC = ("calls", "time_ms", "tokens")
_DIMENSIONS = (*_NUMERIC, "cost")


@dataclass(frozen=True)
class Resources:
    calls: int
    time_ms: int
    tokens: int
    cost: Decimal

    def __post_init__(self):
        if any(type(n) is not int or n < 0 for n in (self.calls, self.time_ms, self.tokens)):
            raise UsageError("invalid_resources")
        if type(self.cost) is not Decimal or not self.cost.is_finite() or self.cost.is_signed():
            raise UsageError("invalid_resources")
        if self.cost.as_tuple().exponent < -24 or self.cost.adjusted() >= 48:
            raise UsageError("invalid_resources")

    def __add__(self, other: Resources) -> Resources:
        with localcontext(_CONTEXT):
            return Resources(
                self.calls + other.calls, self.time_ms + other.time_ms, self.tokens + other.tokens,
                self.cost + other.cost,
            )

    def within(self, ceiling: Resources) -> bool:
        return all(getattr(self, name) <= getattr(ceiling, name) for name in _DIMENSIONS)

    def to_document(self):
        return {
            "calls": self.calls, "time_ms": self.time_ms,
            "tokens": self.tokens, "cost": format(self.cost, "f"),
        }


_ZERO = Resources(0, 0, 0, Decimal(0))


@dataclass(frozen=True)
class BudgetPolicy:
    scope: str
    owner: str
    currency: str
    ceiling: Resources
    shared: bool = False

    def __post_init__(self):
        _identity(self.scope)
        _identity(self.owner)
        _currency(self.currency)
        if type(self.shared) is not bool or type(self.ceiling) is not Resources:
            raise UsageError("invalid_policy")


@dataclass(frozen=True)
class Settlement:
    dispatch: str
    evidence: str
    outcome: str
    actual: Resources
    currency: str

    def __post_init__(self):
        _identity(self.dispatch)
        _identity(self.evidence)
        _currency(self.currency)
        if type(self.actual) is not Resources or self.outcome not in ("confirmed", "no_dispatch"):
            raise UsageError("invalid_settlement")
        if (self.outcome == "no_dispatch" and self.actual != _ZERO) or (
            self.outcome == "confirmed" and self.actual.calls == 0
        ):
            raise UsageError("invalid_settlement")


@dataclass(frozen=True)
class Reservation:
    key: str
    dispatch: str
    product: str
    requested: Resources
    state: str
    settlement: Settlement | None = None


@dataclass(frozen=True)
class LedgerState:
    policy: BudgetPolicy
    reservations: tuple[Reservation, ...] = ()


@dataclass(frozen=True)
class BudgetSnapshot:
    policy: BudgetPolicy
    held: Resources
    spent: Resources
    in_flight: int

    @property
    def over_limit(self):
        return not (self.held + self.spent).within(self.policy.ceiling)


@dataclass(frozen=True)
class Admission:
    reservation: Reservation
    changed: bool


_T = TypeVar("_T")


class AtomicLedger(Protocol):
    def atomic(self, operation: Callable[[LedgerState], tuple[LedgerState, _T]]) -> _T:
        """Read, run and commit inside one host transaction before returning."""
        ...


def _inspect(state):
    held = spent = _ZERO
    in_flight = 0
    for row in state.reservations:
        if row.state in ("reserved", "in_flight"):
            held += row.requested
            in_flight += row.state == "in_flight"
        if row.settlement is not None:
            spent += row.settlement.actual
    return BudgetSnapshot(state.policy, held, spent, in_flight)


def _find(state, key):
    return next((row for row in state.reservations if row.key == key), None)


def _change(state, updated):
    rows = tuple(updated if row.key == updated.key else row for row in state.reservations)
    return replace(state, reservations=rows)


class Reservations:
    """Apply the same transaction rules to local and designated shared stores."""

    def __init__(self, ledger: AtomicLedger, *, authority: str, coordinator: str | None = None):
        self._ledger = ledger
        self._authority = _identity(authority)
        self._coordinator = _identity(coordinator) if coordinator is not None else None

    def _atomic(self, operation):
        def guarded(state):
            if self._authority != state.policy.owner or (
                state.policy.shared and self._coordinator != state.policy.owner
            ):
                raise UsageError("budget_authority")
            return operation(state)

        return self._ledger.atomic(guarded)

    def inspect(self) -> BudgetSnapshot:
        return self._atomic(lambda state: (state, _inspect(state)))

    def reserve(
        self, key: str, *, dispatch: str, product: str, requested: Resources, currency: str,
    ) -> Admission:
        """Replay only a matching reserved or in-flight identity."""
        key, dispatch, product = _identity(key), _identity(dispatch), _identity(product)
        _currency(currency)
        if type(requested) is not Resources or requested.calls == 0:
            raise UsageError("invalid_reservation")

        def admit(state):
            if currency != state.policy.currency:
                raise UsageError("budget_currency")
            existing = _find(state, key)
            if existing is not None:
                if (dispatch, product, requested) != (
                    existing.dispatch, existing.product, existing.requested,
                ):
                    raise UsageError("reservation_conflict")
                if existing.state not in ("reserved", "in_flight"):
                    raise UsageError("reservation_state")
                return state, Admission(existing, False)
            if any(row.dispatch == dispatch for row in state.reservations):
                raise UsageError("dispatch_conflict")
            snapshot = _inspect(state)
            if not (snapshot.held + snapshot.spent + requested).within(state.policy.ceiling):
                raise UsageError("budget_exceeded")
            row = Reservation(key, dispatch, product, requested, "reserved")
            return replace(state, reservations=(*state.reservations, row)), Admission(row, True)

        return self._atomic(admit)

    def begin_dispatch(self, key: str) -> Admission:
        """Persist the possible send before effects. Only a changed result permits the host send."""
        return self._transition(key, "in_flight")

    def release(self, key: str) -> Admission:
        """Release a reservation only while the original dispatch has not begun."""
        return self._transition(key, "released")

    def _transition(self, key, target):
        key = _identity(key)

        def transition(state):
            row = _find(state, key)
            if row is None:
                raise UsageError("unknown_reservation")
            if row.state == target:
                return state, Admission(row, False)
            if row.state != "reserved":
                raise UsageError("reservation_state")
            if target == "in_flight" and _inspect(state).over_limit:
                raise UsageError("budget_exceeded")
            updated = replace(row, state=target)
            return _change(state, updated), Admission(updated, True)

        return self._atomic(transition)

    def settle(self, key: str, evidence: Settlement) -> Admission:
        key = _identity(key)
        if type(evidence) is not Settlement:
            raise UsageError("invalid_settlement")

        def settle(state):
            row = _find(state, key)
            if row is None:
                raise UsageError("unknown_reservation")
            if evidence.dispatch != row.dispatch or evidence.currency != state.policy.currency:
                raise UsageError("settlement_identity")
            if row.settlement is not None:
                if row.settlement != evidence:
                    raise UsageError("settlement_conflict")
                return state, Admission(row, False)
            if row.state != "in_flight":
                raise UsageError("reservation_state")
            if any(r.settlement and r.settlement.evidence == evidence.evidence
                   for r in state.reservations):
                raise UsageError("settlement_conflict")
            updated = replace(row, state="settled", settlement=evidence)
            return _change(state, updated), Admission(updated, True)

        return self._atomic(settle)


def advisory_limits(document):
    from . import _counter, _numbered

    _numbered(document, {*_DIMENSIONS, "currency"})
    return _currency(document["currency"]), Resources(
        *(_counter(document[name]) for name in _NUMERIC), _amount(document["cost"]),
    )
