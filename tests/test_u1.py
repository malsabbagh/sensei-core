import json
import unittest
from dataclasses import FrozenInstanceError, replace
from decimal import Decimal, localcontext

from sensei_core.usage import (
    PriceBook,
    Receipt,
    Units,
    UsageError,
    decode_receipts,
    encode_receipts,
    price,
    reconcile,
    rounded_amount,
)

BASE = {
    "version": 1,
    "operation": "synthetic-operation",
    "event": "first-event",
    "request": "first-request",
    "product": "review",
    "stage": "primary",
    "task": "fixture-task",
    "provider": "fixture",
    "model": "example",
    "attempt": 1,
    "occurred_ms": 1000,
    "observed_ms": 1500,
    "source": "estimate",
    "outcome": "confirmed",
    "rate_version": "fixture-rates",
    "currency": "USD",
    "units": {
        "input": 100, "cached_input": 20, "output": 50, "reasoning": 10,
        "cached_in_input": True, "reasoning_in_output": True,
    },
}
RATE = {
    "provider": "fixture", "model": "example", "rate_version": "fixture-rates",
    "currency": "USD",
    "per_token": {"input": "0.00001", "cached_input": "0.000002", "output": "0.00002",
                  "reasoning": "0.00003"},
}


def receipt(**changes):
    values = {**BASE, **changes}
    return Receipt.from_document({key: val for key, val in values.items() if val is not None})


def book(*rates):
    return PriceBook.from_document({"version": 1, "rates": list(rates)})


class UsageTests(unittest.TestCase):
    def test_price_disjoint_units_once_and_round_at_display(self):
        row = receipt()
        self.assertEqual(row.units.billable(), {"input": 80, "cached_input": 20,
                                                "output": 40, "reasoning": 10})
        with localcontext() as ctx:
            ctx.prec = 2
            cost = price(row, book(RATE))
            self.assertEqual(cost.amount, Decimal("0.00194"))
            self.assertEqual(cost.status, "estimate")
            self.assertEqual(rounded_amount(Decimal("0.1234565")), "0.123456")
            self.assertEqual(rounded_amount(Decimal("0.1234575")), "0.123458")
        disjoint = replace(row, units=Units(80, 20, 40, 10, False, False))
        self.assertEqual(price(disjoint, book(RATE)), cost)

    def test_unavailable_partial_subscription_and_currency(self):
        row = receipt()
        self.assertEqual(price(row, book()).missing, ("missing_rate",))
        eur_rate = {**RATE, "currency": "EUR"}
        self.assertEqual(price(row, book(eur_rate)).status, "unknown")
        priced = price(replace(row, currency="EUR"), book(RATE, eur_rate))
        self.assertEqual((priced.status, priced.currency), ("estimate", "EUR"))
        partial = price(replace(row, units=Units(100, None, 50, 10, True, True)), book(RATE))
        self.assertEqual((partial.status, partial.amount, partial.missing),
                         ("partial", Decimal("0.00110"), ("input", "cached_input")))
        partial = price(row, book({**RATE, "per_token": {"input": "0.00001"}}))
        self.assertEqual((partial.status, partial.amount, partial.missing),
                         ("partial", Decimal("0.00080"), ("cached_input", "output", "reasoning")))
        observed = receipt(source="provider", rate_version=None, amount="0.029999", currency="EUR")
        self.assertEqual((price(observed).status, price(observed).amount),
                         ("measured", Decimal("0.029999")))
        subscribed = receipt(source="subscription", rate_version=None, currency=None)
        self.assertEqual((price(subscribed).status, price(subscribed).amount), ("subscription", None))

    def test_replay_is_neutral_and_conflicting_copies_are_refused(self):
        first = receipt()
        retry = receipt(event="retry-event", request="retry-request", attempt=2)
        self.assertEqual(reconcile([retry, first, first]), (first, retry))
        with self.assertRaisesRegex(UsageError, "^conflicting_event$"):
            reconcile([first, replace(first, product="qa")])
        with self.assertRaisesRegex(UsageError, "^conflicting_attempt$"):
            reconcile([first, replace(first, operation="copied-operation", event="new-event")])
        with self.assertRaisesRegex(UsageError, "^conflicting_event$"):
            reconcile([first, replace(first, observed_ms=first.observed_ms + 1)])
        with self.assertRaises(FrozenInstanceError):
            first.request = "rewritten"

    def test_original_evidence_correction_and_unknown_round_trip(self):
        unknown = receipt(outcome="unknown")
        record = json.loads(json.dumps(encode_receipts([unknown])))
        self.assertEqual(decode_receipts(record), (unknown,))
        self.assertEqual(price(decode_receipts(record)[0], book(RATE)).missing, ("unknown_outcome",))
        correction = receipt(event="correction", corrects=unknown.event, source="provider",
                             rate_version=None, amount="0.08", observed_ms=2000)
        self.assertEqual(reconcile([correction, unknown, correction]), (correction,))
        with self.assertRaisesRegex(UsageError, "^missing_predecessor$"):
            reconcile([correction])
        with self.assertRaisesRegex(UsageError, "^conflicting_correction$"):
            reconcile([unknown, correction, replace(correction, event="fork")])
        with self.assertRaisesRegex(UsageError, "^cyclic_correction$"):
            reconcile([correction, replace(unknown, observed_ms=2000, corrects=correction.event)])

    def test_corrections_cannot_move_between_original_attempts(self):
        first = receipt()
        second = receipt(event="second", request="second-request", attempt=2)
        for key, changed in (
            ("attempt", 2), ("request", second.request), ("model", "different-model"),
            ("provider", "different-provider"), ("product", "qa"), ("task", "other-task"),
            ("stage", "other-stage"), ("occurred_ms", first.occurred_ms + 1),
        ):
            with self.subTest(key=key), self.assertRaisesRegex(UsageError, "^conflicting_correction$"):
                reconcile([first, second, replace(first, event="update", corrects=first.event, **{key: changed})])

    def test_invalid_units_money_and_identity(self):
        for fields, error in (
            ({"units": {"input": -1}}, "invalid_counter"),
            ({"units": {"output": 1, "reasoning": 2, "reasoning_in_output": True}}, "invalid_overlap"),
            ({"units": {"input": True}}, "invalid_counter"),
            ({"source": "provider", "rate_version": None, "amount": 0.1}, "invalid_amount"),
            ({"task": "fixture/sensitive-task"}, "invalid_identity"),
            ({"observed_ms": 999}, "invalid_timestamps"),
        ):
            with self.subTest(fields=fields), self.assertRaisesRegex(UsageError, f"^{error}$"):
                receipt(**fields)
