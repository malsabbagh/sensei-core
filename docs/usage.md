# Usage receipts and prices

Core prices opt-in, redacted accounting records from product hosts. Keep the
original operation, event and provider request identities when sharing a
receipt. Use stable opaque aliases produced by the host for identifiers and
tasks. Retain the originating product, stage and attempt. Keep account names,
customer identifiers, provider payloads, credentials and paths out of exports.

A version 1 receipt uses these fields.

```json
{
  "version": 1,
  "operation": "example-operation",
  "event": "example-event",
  "request": "example-request",
  "product": "review",
  "stage": "primary",
  "task": "example-task",
  "provider": "fixture",
  "model": "example",
  "attempt": 1,
  "occurred_ms": 1000,
  "observed_ms": 1500,
  "source": "estimate",
  "outcome": "confirmed",
  "currency": "USD",
  "rate_version": "fixture-rates",
  "units": {
    "input": 100,
    "cached_input": 20,
    "output": 50,
    "reasoning": 10,
    "cached_in_input": true,
    "reasoning_in_output": true
  }
}
```

Times are nonnegative Unix milliseconds in UTC. `occurred_ms` remains the
original activity time and `observed_ms` tracks the observation. Optional
`elapsed_ms` is actual host-observed execution duration. Attempt numbers
start at one within a stage. Distinct paid retries carry distinct attempt and
original request identities. The import envelope is `{"version":1,"receipts":[...]}`.

Inclusive input and output totals have the known cached or reasoning subset
subtracted before pricing. A false inclusion flag means the total already
excludes that subset. Omit a flag when overlap is unknown. Explicit zero
counts are observations. An omitted count is unknown. Negative counts and an
inclusive subset larger than its total trigger fixed refusals. When overlap
is unknown, Core can price the known subset and report the ordinary units
as unresolved.

Use a version 1 price book containing explicit prices for the exact
provider, model, rate version and currency. Prices are decimal strings per
individual token, for example the following `rates.json`.

```json
{
  "version": 1,
  "rates": [{
    "provider": "fixture",
    "model": "example",
    "rate_version": "fixture-rates",
    "currency": "USD",
    "per_token": {
      "input": "0.00001",
      "cached_input": "0.000002",
      "output": "0.00002",
      "reasoning": "0.00003"
    }
  }]
}
```

`estimate` receipts pin a rate version and currency. Missing rows and fields
are unknown wherever they may carry a charge. An explicit zero price or
zero observed units contributes zero for that unit. The example totals
USD 0.001940 after separating 80 ordinary input tokens, 20 cached input
tokens, 40 visible output tokens and 10 reasoning tokens. Core rounds display
totals once to six decimal places using round-half-even and performs no
currency conversions.

A `provider` receipt with a decimal `amount` and `currency` carries a measured
charge. `subscription` describes subscription usage as a separate category.
`unavailable` retains unavailable usage, with or without token observations.
An unknown outcome has unresolved pricing unless the provider reports an
actual charge. These distinctions survive export and import.

```python
import json
from pathlib import Path
from sensei_core.usage import PriceBook, decode_receipts, price, reconcile, rounded_amount

receipts = decode_receipts(json.loads(Path("receipts.json").read_text()))
prices = PriceBook.from_document(json.loads(Path("rates.json").read_text()))
for receipt in reconcile(receipts):
    cost = price(receipt, prices)
    if cost.amount is not None:
        print(cost.currency, cost.status, rounded_amount(cost.amount))
```

Exact replay leaves totals unchanged. Different contents under the same
operation and event cause reconciliation to fail, even if only the
observation timestamp differs. Record a later observation with a new event
and a predecessor reference. Reusing a provider request
or an operation, stage and attempt across root events also causes refusal.
A correction uses a new event and a `corrects` reference to its predecessor
event in the same operation. Include the whole chain in an export. Each
event may have one successor. The original identity, attribution and
occurrence time stay fixed. The newest correction replaces the previous
observation in totals.

## Mapping from ReviewSensei

ReviewSensei's `src/review_sensei/provider_usage.py` captures per-stage physical
dispatches, retries, observed identities, nullable prompt/completion usage
and provider charges. Map a confirmed cached prompt subset and inclusive
reasoning flag explicitly. Preserve uncertainty from a sent request with
an unknown outcome. The hosted V6 batch and recovery code verifies native
call, evidence and replay receipts. Keep its metering, decision/verifier
accounting and ownership in the host. Export one Core receipt per eligible
original paid attempt and retain canonical attribution across host exports.
Core receipt reconciliation runs independently of host admission. To roll
back, stop generating Core exports and continue using native records.

## Usage reports and budget status

```sh
sensei-core usage report --receipts receipts.json --rates rates.json \
  --group-by product --group-by provider --since-ms 1000 --until-ms 2000 --json
sensei-core budget status --receipts receipts.json --rates rates.json --limits limits.json
```

Pass multiple `--receipts` files to reconcile shared exports. Each named
document can be up to 65,536 UTF-8 bytes. The report reconciles the complete
set before filtering, so corrections can refer to an observation in an
earlier file or outside the requested range. The range includes its lower
bound and excludes its upper bound. Grouping is optional by provider, product
and task. Reports give each receipt's costs to its original attribution.
Standard output is human-readable unless `--json` is supplied.

Budget status can compare observed charges and quantities with this
synthetic set of operator-supplied advisory ceilings saved as `limits.json`.

```json
{"version":1,"calls":2,"time_ms":500,"tokens":1000,"cost":"0.001","currency":"USD"}
```

Currency subtotals separate measured, estimated and partial money. The
advisory cost comparison includes all three exact decimal components of
the selected currency in its observed subtotal and exposes them in
`by_source`. An above-limit subtotal may therefore include estimates or
partial prices. The comparison counts incomplete charges by their known
currency. Charges with no currency are reported separately as
`unattributed_receipts` and keep the comparison unresolved when its subtotal
does not already exceed the limit. A report file carries no budget authority.

## Host-owned reservations

Use `sensei_core.usage.budget.Reservations` with a product-owned `AtomicLedger`.
The host implements `atomic(operation)`, providing the current immutable
`LedgerState` inside one serializable transaction. The callback returns the
updated state and the result. Commit before returning the result, discard
updates when the callback raises and retain the persistent state on restart.
The host authenticates access to that store and validates the original
evidence before calling `settle`. Core supplies no shared service or disk
ledger. A local store uses an explicit local owner. A shared store requires
a designated owner and its matching coordinator. Use one authoritative
store for a shared budget.

Call `reserve` with an idempotency key, the original host dispatch identity,
the reporting product, bounded `Resources` and the policy currency. All four
ceilings apply to held plus spent resources. A reservation must cover at
least one call. Replaying a matching reserve returns the original active
reserved or in-flight state with `changed=False`. Released and settled keys
are terminal. Distinct paid retry dispatches need distinct keys and
reservations. Call
`begin_dispatch` immediately before the product may send. Only the committed
transition with `changed=True` permits the product to proceed under its
own authorization. An already in-flight reservation after a crash or retry
requires reconciliation with the original dispatch. Pending reservations
can be released before dispatch. Release records that dispatch never began.
An in-flight reservation instead needs authoritative settlement evidence,
including explicit no-dispatch evidence if the host can establish it.
Both paths free held capacity without recording spend. No-dispatch
settlement retains the host evidence on the original attempt. Timeouts and
unresolved amounts leave the reservation held. The product enforces its
runtime limits as well as reserving the expected maximum.

Exact settlement replay leaves spend unchanged. Conflicting keys,
dispatches, evidence and settlement totals trigger refusal. Recover the
original host record and reconcile under its original identity. A measured
overrun still enters the ledger and prevents further admission when the
ceiling is exhausted. The host can update ceilings atomically without
rewriting the existing reservations. Lower ceilings block new admission
and can block pending dispatch. Policy identity, currency and ownership
belong to the budget scope. Start a new explicit scope when changing them
and carry any unresolved liability forward through host reconciliation.
To roll back, stop routing new admissions through Core and keep the
original host ledger accessible until all holds are settled.
