import io
import json
import pickle
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stderr, redirect_stdout
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier

from test_u1 import RATE, receipt

from sensei_core.cli import Parser
from sensei_core.usage import PriceBook, UsageError, add_cli, encode_receipts
from sensei_core.usage._report import report
from sensei_core.usage.budget import BudgetPolicy, LedgerState, Reservations, Resources, Settlement


class SqliteFixtureLedger:
    """Persist only trusted test records. No fixture transport or real ledger."""

    def __init__(self, path, initial=None):
        self.path = path
        if initial is not None:
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("CREATE TABLE budget (state BLOB NOT NULL)")
                db.execute("INSERT INTO budget VALUES (?)", (pickle.dumps(initial),))

    def atomic(self, operation):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            state = pickle.loads(db.execute("SELECT state FROM budget").fetchone()[0])
            updated, result = operation(state)
            if updated != state:
                db.execute("UPDATE budget SET state = ?", (pickle.dumps(updated),))
            return result


REQUEST = Resources(1, 200, 50, Decimal("0.02"))


def reserve(service, key):
    return service.reserve(key, dispatch="dispatch-" + key, product="review",
                           requested=REQUEST, currency="USD")


def invoke(*arguments):
    parser = Parser()
    add_cli(parser.add_subparsers(required=True))
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        args = parser.parse_args(arguments)
        code = args.handler(args)
    return code, out.getvalue(), err.getvalue()


class BudgetTests(unittest.TestCase):
    def test_race_recovery_and_repeated_settlement(self):
        policy = BudgetPolicy("fixture-window", "manager", "USD", REQUEST, shared=True)
        with TemporaryDirectory() as path:
            database = Path(path) / "budget.db"
            ledger = SqliteFixtureLedger(database, LedgerState(policy))
            with self.assertRaisesRegex(UsageError, "^budget_authority$"):
                Reservations(ledger, authority="manager").inspect()
            with self.assertRaisesRegex(UsageError, "^budget_authority$"):
                Reservations(ledger, authority="review", coordinator="manager").inspect()
            budget = Reservations(ledger, authority="manager", coordinator="manager")
            ready = Barrier(2)

            def race(key, reservations=budget):
                ready.wait(3)
                try:
                    return reserve(reservations, key).reservation.key
                except UsageError as error:
                    return str(error)

            with ThreadPoolExecutor(2) as peers:
                results = list(peers.map(race, ("first", "second"), timeout=8))
            self.assertEqual(results.count("budget_exceeded"), 1)
            winner = next(value for value in results if value != "budget_exceeded")
            self.assertFalse(reserve(budget, winner).changed)
            self.assertTrue(budget.begin_dispatch(winner).changed)
            del race, budget, ledger

            restarted = Reservations(SqliteFixtureLedger(database), authority="manager",
                                     coordinator="manager")
            self.assertEqual(restarted.inspect().in_flight, 1)
            self.assertFalse(restarted.begin_dispatch(winner).changed)
            with self.assertRaisesRegex(UsageError, "^reservation_state$"):
                restarted.release(winner)
            with self.assertRaisesRegex(UsageError, "^budget_exceeded$"):
                reserve(restarted, "new")
            actual = Resources(1, 100, 10, Decimal("0.01"))
            evidence = Settlement("dispatch-" + winner, "observed-attempt", "confirmed", actual, "USD")
            self.assertTrue(restarted.settle(winner, evidence).changed)
            self.assertFalse(restarted.settle(winner, evidence).changed)
            self.assertEqual(restarted.inspect().spent, actual)
            with self.assertRaisesRegex(UsageError, "^settlement_conflict$"):
                restarted.settle(winner, replace(evidence, evidence="conflicting-evidence"))

    def test_zero_call_ceiling_and_overrun(self):
        with TemporaryDirectory() as path:
            policy = BudgetPolicy("local", "review", "USD", replace(REQUEST, calls=0))
            ledger = SqliteFixtureLedger(Path(path) / "budget.db", LedgerState(policy))
            budget = Reservations(ledger, authority="review")
            with self.assertRaisesRegex(UsageError, "^budget_exceeded$"):
                reserve(budget, "one")
            ledger.atomic(lambda state: (replace(state, policy=replace(policy, ceiling=REQUEST)), None))
            reserve(budget, "one")
            self.assertTrue(budget.release("one").changed)
            self.assertFalse(budget.release("one").changed)
            reserve(budget, "two")
            budget.begin_dispatch("two")
            with self.assertRaisesRegex(UsageError, "^settlement_identity$"):
                budget.settle("two", Settlement("other", "receipt", "confirmed", REQUEST, "USD"))
            actual = replace(REQUEST, cost=Decimal("0.024"))
            budget.settle("two", Settlement("dispatch-two", "receipt", "confirmed", actual, "USD"))
            self.assertTrue(budget.inspect().over_limit)
            self.assertEqual(budget.inspect().spent, actual)
            with self.assertRaisesRegex(UsageError, "^budget_exceeded$"):
                reserve(budget, "three")

    def test_no_dispatch_paths_free_capacity_and_preserve_terminal_identity(self):
        with TemporaryDirectory() as path:
            policy = BudgetPolicy("local", "review", "USD", REQUEST)
            ledger = SqliteFixtureLedger(Path(path) / "budget.db", LedgerState(policy))
            budget = Reservations(ledger, authority="review")
            reserve(budget, "unstarted")
            released = budget.release("unstarted")
            self.assertEqual(released.reservation.state, "released")
            self.assertIsNone(released.reservation.settlement)
            self.assertFalse(budget.release("unstarted").changed)

            reserve(budget, "started")
            budget.begin_dispatch("started")
            active = reserve(budget, "started")
            self.assertEqual((active.reservation.state, active.changed), ("in_flight", False))
            zero = Resources(0, 0, 0, Decimal(0))
            proof = Settlement("dispatch-started", "original-proof", "no_dispatch", zero, "USD")
            settled = budget.settle("started", proof)
            self.assertEqual((settled.reservation.state, settled.reservation.settlement), ("settled", proof))
            self.assertFalse(budget.settle("started", proof).changed)
            snapshot = budget.inspect()
            self.assertEqual((snapshot.held, snapshot.spent, snapshot.in_flight), (zero, zero, 0))
            for key in ("unstarted", "started"):
                with self.subTest(key=key), self.assertRaisesRegex(UsageError, "^reservation_state$"):
                    reserve(budget, key)
            self.assertTrue(reserve(budget, "new").changed)

    def test_advisory_currency_comparison_separates_sources_and_unknown_currency(self):
        measured = receipt(event="measured", request="measured-request", attempt=2, source="provider",
                           rate_version=None, amount="0.02")
        unattributed = receipt(event="unattributed", request="no-currency", attempt=3,
                               source="subscription", currency=None, rate_version=None)
        eur = receipt(event="other-currency", request="eur", attempt=4,
                      source="unavailable", currency="EUR", rate_version=None)
        price_book = PriceBook.from_document({"version": 1, "rates": [RATE]})
        cost = report([receipt(), measured, unattributed, eur], price_book,
                      limits=("USD", replace(REQUEST, cost=Decimal("0.03"))))["summary"]["comparison"]["cost"]
        self.assertEqual({key: Decimal(value) for key, value in cost["by_source"].items()},
                         {"measured": Decimal("0.02"), "estimate": Decimal("0.00194"), "partial": Decimal(0)})
        self.assertEqual(Decimal(cost["observed"]), Decimal("0.02194"))
        self.assertEqual(cost["incomplete_receipts"], 0)
        self.assertEqual(cost["unattributed_receipts"], 1)
        self.assertEqual(cost["status"], "unresolved")

    def test_every_dimension_constrains_a_reservation(self):
        with TemporaryDirectory() as path:
            for field in ("time_ms", "tokens", "cost"):
                with self.subTest(field=field):
                    ceiling = replace(REQUEST, **{field: Decimal(0) if field == "cost" else 0})
                    policy = BudgetPolicy("local", "review", "USD", ceiling)
                    ledger = SqliteFixtureLedger(Path(path) / (field + ".db"), LedgerState(policy))
                    with self.assertRaisesRegex(UsageError, "^budget_exceeded$"):
                        reserve(Reservations(ledger, authority="review"), "one")

    def test_cli_cross_product_receipts_and_advisory_budget(self):
        shared = receipt(elapsed_ms=300)
        manager = receipt(operation="manager-operation", event="missing-rate", request="manager-req",
                          product="manager", rate_version="absent-rates", occurred_ms=1200)
        qa = receipt(operation="qa-operation", event="qa-event", request="qa-req", product="qa",
                     outcome="unknown", occurred_ms=1300)
        code = receipt(operation="code-operation", event="code-event", request="code-req", product="code",
                       source="provider", rate_version=None, currency="EUR", amount="0.0045",
                       occurred_ms=1400, elapsed_ms=200)
        with TemporaryDirectory() as path:
            root = Path(path)
            first = root / "export-one.json"
            second = root / "export-two.json"
            rates = root / "rates.json"
            limits = root / "advisory-limits.json"
            first.write_text(json.dumps(encode_receipts([shared, manager])))
            second.write_text(json.dumps(encode_receipts([code, qa, shared])))
            rates.write_text(json.dumps({"version": 1, "rates": [RATE]}))
            limits.write_text(json.dumps(
                {"version": 1, "cost": "0.001", "currency": "USD", "calls": 2,
                 "tokens": 1000, "time_ms": 500},
            ))
            flags = ("--receipts", str(first), "--receipts", str(second), "--rates", str(rates))
            result, stdout, stderr = invoke("usage", "report", *flags,
                                           "--group-by", "product", "--group-by", "provider", "--json")
            self.assertEqual((result, stderr), (0, ""))
            report = json.loads(stdout)
            totals = report["summary"]
            self.assertEqual(totals["receipts"], 4)
            self.assertEqual(totals["costs"]["USD"]["estimate"], "0.001940")
            self.assertEqual(totals["costs"]["EUR"]["measured"], "0.004500")
            self.assertEqual(totals["unknown_outcomes"], 1)
            self.assertEqual(len(totals["unresolved"]), 2)
            self.assertEqual({row["key"]["product"] for row in report["groups"]},
                             {"review", "manager", "qa", "code"})

            result, stdout, stderr = invoke("budget", "status", *flags, "--limits", str(limits))
            self.assertEqual((result, stderr), (0, ""))
            self.assertIn("Advisory usage for 4 receipts", stdout)
            self.assertIn("cost 0.001940/0.001 observed_above_limit", stdout)
            result, stdout, stderr = invoke("budget", "status", *flags, "--limits", str(limits),
                                           "--since-ms", "1000", "--until-ms", "1100", "--json")
            self.assertEqual((result, stderr), (0, ""))
            report = json.loads(stdout)
            self.assertEqual(report["authority"], "advisory")
            self.assertEqual(report["summary"]["receipts"], 1)
            self.assertEqual(report["summary"]["comparison"]["time_ms"]["observed"], 300)

            limits.write_text(json.dumps({"version": 1, "authority": "manager"}))
            result, stdout, stderr = invoke("budget", "status", *flags, "--limits", str(limits))
            self.assertEqual((result, stdout, json.loads(stderr)),
                             (1, "", {"error": "invalid_document"}))
