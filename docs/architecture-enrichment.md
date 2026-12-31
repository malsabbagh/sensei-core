# Reviewed architecture annotations

Architecture enrichment is an optional experiment. It can suggest a
domain alias for an already approved candidate in deterministic selection.
Required evidence and scope still come from the product's graph, policy
and pinned source.

## Preview, review and reuse

A verified W1 snapshot, independent reader grant, local source pins and one
selected changed module are the inputs. Provide only dependencies approved
for the same purpose. Preview works without credentials, a host or a model.
It reports the scoped module, route alias, model, policy digest, encoded
request size and hard resource limits. Only verified symbol, test and
declared rule observations enter the request. Source comments, bodies and
unapproved paths stay local.

```python
from sensei_core.knowledge.enrichment import (
    Module, OverlayCache, Review, preview, validate_annotation,
)

plan = preview(
    snapshot_bytes, grant=reader_grant, roots=local_roots,
    module=Module("billing", "ledger.py"),
    changed=(Module("billing", "ledger.py"),),
    dependencies=(Module("billing", "amounts.py"),),
    config=enrichment_config,
)
report = plan.to_dict()

# An offline fixture or a separately approved request can supply the draft.
draft = validate_annotation(plan, candidate_annotation)
material_for_local_review = draft.to_dict()
# The authorized reviewer decides after checking the cited source.
cache = OverlayCache(private_directory)
overlay = cache.store(plan, draft, Review("local-review", draft.digest, accepted=True))
binding = overlay.bind(plan)
assert cache.load(plan, frozen=binding).digest == overlay.digest
```

Each citation must match an authorized fact's identity, repository, path,
blob, symbol and inclusive line span. At least one citation must refer to
the selected module. A proposed relationship must refer to a cited
dependency. Local review decides whether the claim follows from the source.
Known forbidden aliases and a review that reports disagreement with an
authoritative rule prevent storage. Invalid, invented and stale citations
are refused. A source-matched citation alone grants no authority to a
summary.

The cache lives in an existing private directory separate from the graph
and product workspace. One immutable reviewed record is stored per
evidence key. Unchanged relevant evidence can be reused across unrelated
repository revisions. Changed cited source or dependencies, trust domain,
privacy policy, prompt, sanitizer or route/model identity produce a
different key. Bind both the current snapshot and exact overlay digest to
each run. Frozen replay reopens that binding locally and holds on a missing
or changed overlay. Use `cache.purge(plan)` to check a record and
`cache.purge(plan, apply=True)` to remove it explicitly.

## Explicit host route

Create `Config` with a resolved JSON-object API route, pinned model and
prompt versions, U2 resource ceiling, currency and L2 byte, token and time
admission. The product supplies its current reader grant, changed module
selection, and authoritative exclusions. Use `prepare_request` with an
active P3 boundary and explicit enable/invoke flags to seal the exact
preview bytes. The product's original host issues the L2 grant against
that packet. Pass the grant and the product's U2 reservations to
`invoke_enrichment`.

An equivalent reviewed overlay is returned before a new reservation or host
call. A cache miss requires a changed module and one scoped host grant.
Exhausted budgets hold. Unknown sends stay with the original host for
reconciliation. A bounded L2 response can produce a draft through
`draft_from_response`, then it follows the same explicit review step.
Core has no retry, fallback or credential source. A fixture response
demonstrates mechanics only.

Pass the overlay to `optional_candidate` only in the product's optional
evidence path. It contributes reviewed lexical terms for an already
approved candidate at the same path, blob and source digest. It never
contributes required evidence, permissions, rules, graph edges or product
decisions.

## Synthetic result

The K7 tests exercise three isolated query fixtures. Deterministic
selection found one of the two pinned target cases. The reviewed
`dunning notice` alias found the second target and left the unsupported
query without a result. Mandatory evidence was still unavailable in both
conditions when its original source was absent.

A separate fake transport fixture recorded one acknowledged request, one
reviewed cache hit on the second explicit invocation, and normalized
counts of 200 input and 45 output tokens. The fake request spent $0. The
test reserves a synthetic ceiling of USD 0.01. Negative fixtures reject a
false summary on review, an invented citation, an unsupported
relationship, a policy-conflicting alias and sensitive content. Dependency,
policy, model and prompt changes invalidate reuse. Frozen replay makes no
calls.

Keep the experiment opt-in. This small authored fixture supports the
overlay mechanism, while a real model's accuracy, operating cost and
incremental value remain unmeasured. To roll back, stop supplying overlays
to optional selection and purge the private records if needed.
