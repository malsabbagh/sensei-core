"""Read-only summaries of opt-in exports."""

from decimal import Decimal, localcontext

from . import (
    _CONTEXT,
    _EMPTY_PRICE_BOOK,
    PriceBook,
    UsageError,
    _counter,
    price,
    reconcile,
    rounded_amount,
)

_GROUPS = ("provider", "product", "task")


def _totals(rows, book, limits=None):
    costs, unresolved, statuses = {}, [], {}
    elapsed = tokens = missing_elapsed = missing_tokens = unknown_outcomes = 0
    with localcontext(_CONTEXT):
        for row in rows:
            observed_units = row.units.billable().values()
            tokens += sum(n for n in observed_units if n is not None)
            missing_tokens += any(n is None for n in observed_units)
            missing_elapsed += row.elapsed_ms is None
            elapsed += row.elapsed_ms or 0

            charge = price(row, book)
            statuses[charge.status] = 1 + statuses.get(charge.status, 0)
            if charge.amount is not None:
                by_source = costs.setdefault(
                    charge.currency, dict.fromkeys(("measured", "estimate", "partial"), Decimal(0)),
                )
                by_source[charge.status] += charge.amount
            unknown_outcomes += row.outcome == "unknown"
            if charge.missing or charge.status == "subscription" or row.outcome == "unknown":
                unresolved.append({
                    "operation": row.operation,
                    "event": row.event,
                    "outcome": row.outcome,
                    "charge": charge.status,
                    "missing_charge_fields": list(charge.missing),
                    "currency": charge.currency,
                })

        summary = {
            "receipts": len(rows),
            "unknown_outcomes": unknown_outcomes,
            "charge_counts": statuses,
            "costs": {
                currency: {key: rounded_amount(value) for key, value in items.items()}
                for currency, items in sorted(costs.items())
            },
            "time_ms": {"known": elapsed, "incomplete_receipts": missing_elapsed},
            "tokens": {"known": tokens, "incomplete_receipts": missing_tokens},
            "unresolved": unresolved,
        }
        if limits is not None:
            currency, ceilings = limits
            by_source = costs.get(currency, dict.fromkeys(("measured", "estimate", "partial"), Decimal(0)))
            subtotal = sum(by_source.values(), Decimal(0))
            charge_gaps = [row for row in unresolved if row["charge"] in ("partial", "unknown", "subscription")]
            incomplete = sum(row["currency"] == currency for row in charge_gaps)
            unattributed = sum(row["currency"] is None for row in charge_gaps)
            cost = _compare(subtotal, incomplete, ceilings.cost, currency)
            if unattributed and cost["status"] == "within_observations":
                cost["status"] = "unresolved"
            cost.update(unattributed_receipts=unattributed,
                        by_source={key: format(amount, "f") for key, amount in by_source.items()})
            summary["comparison"] = {
                "calls": _compare(len(rows) - unknown_outcomes, unknown_outcomes, ceilings.calls),
                "time_ms": _compare(elapsed, missing_elapsed, ceilings.time_ms),
                "tokens": _compare(tokens, missing_tokens, ceilings.tokens),
                "cost": cost,
            }
        return summary


def _compare(observed, unresolved, limit, currency=None):
    status = "within_observations"
    if observed > limit:
        status = "observed_above_limit"
    elif unresolved:
        status = "unresolved"
    values = {"incomplete_receipts": unresolved, "status": status}
    if currency is None:
        values.update(observed=observed, limit=limit)
    else:
        values.update(currency=currency, observed=format(observed, "f"), limit=format(limit, "f"))
    return values


def report(
    receipts, book: PriceBook = _EMPTY_PRICE_BOOK, *, group_by=(), since_ms=None, until_ms=None,
    limits=None,
):
    if (
        not isinstance(group_by, (list, tuple))
        or any(key not in _GROUPS for key in group_by)
        or len(set(group_by)) != len(group_by)
    ):
        raise UsageError("invalid_group")
    for value in (since_ms, until_ms):
        if value is not None:
            _counter(value)
    if since_ms is not None and until_ms is not None and since_ms >= until_ms:
        raise UsageError("invalid_range")
    rows = [
        row for row in reconcile(receipts)
        if (since_ms is None or since_ms <= row.occurred_ms)
        and (until_ms is None or row.occurred_ms < until_ms)
    ]
    groups = {}
    if group_by:
        for row in rows:
            key = tuple(getattr(row, field) for field in group_by)
            groups.setdefault(key, []).append(row)
    return {
        "version": 1,
        "authority": "advisory",
        "range": {"since_ms": since_ms, "until_ms": until_ms},
        "summary": _totals(rows, book, limits),
        "groups": [
            {"key": dict(zip(group_by, key)), "summary": _totals(group, book)}
            for key, group in sorted(groups.items())
        ],
    }


def human_output(result):
    summary = result["summary"]
    lines = [
        f'Advisory usage for {summary["receipts"]} receipts',
        f'Unknown outcomes {summary["unknown_outcomes"]}',
    ]
    for unit in ("tokens", "time_ms"):
        row = summary[unit]
        lines.append(f'{unit} {row["known"]} ({row["incomplete_receipts"]} incomplete)')
    for currency, costs in summary["costs"].items():
        lines.append(
            f'{currency} measured {costs["measured"]}, estimated {costs["estimate"]}, '
            f'partial {costs["partial"]}'
        )
    for status, count in sorted(summary["charge_counts"].items()):
        lines.append(f"{status} receipts {count}")
    for group in result["groups"]:
        key = " ".join(f"{name}={value}" for name, value in group["key"].items())
        lines.append(f'{key} receipts {group["summary"]["receipts"]}')
        for currency, costs in group["summary"]["costs"].items():
            lines.append(
                f'  {currency} measured {costs["measured"]}, estimated {costs["estimate"]}, '
                f'partial {costs["partial"]}'
            )
    for name, row in summary.get("comparison", {}).items():
        lines.append(f'{name} {row["observed"]}/{row["limit"]} {row["status"]}')
        if name == "cost":
            sources = row["by_source"]
            lines.append(
                f'  {row["currency"]} observed subtotal includes measured {sources["measured"]}, '
                f'estimated {sources["estimate"]}, partial {sources["partial"]}. '
                f'{row["incomplete_receipts"]} incomplete in currency, '
                f'{row["unattributed_receipts"]} without currency'
            )
    return "\n".join(lines)
