# Stage evidence coverage and packing

Use `sensei_core.context.packing` to pack a single stage. The product
supplies the active route, current candidate grant, verified whole inputs,
mandatory obligations, ranking and exact measurement. Core computes a
selection and checks the final measurement. The product authorizes and
dispatches the request through its own final privacy boundary.

## Coverage and order

Give each item and obligation an opaque local alias. Use aliases intended
for operator diagnostics. Keep source paths, names and raw inputs in the
host's private mapping. Pass complete, immutable bytes for each permitted
file, target marker or fact. When the producer has the expected SHA-256
of an item, supply it as `expected_sha256`. A digest mismatch makes the
item stale. Include only status metadata for inaccessible, missing,
ambiguous, stale or unsupported items.

An obligation requires all of its linked evidence IDs. Declare a policy
obligation even when its evidence is missing. A required obligation with no
links holds the stage. A required policy obligation marked `contradicted`
establishes a policy contradiction only when all its evidence is verified.
Set `native_outcome="hold"` to preserve an independent product denial.
Set `native_outcome="no_change"` only for an existing fix the product
verified. Core also requires covered evidence of kind `existing_fix` and
coverage of every mandatory obligation for a no-change result. Validation
also checks any supplied selection references against current evidence.

Core reserves every mandatory item once in obligation order, even when its
ID is missing from the ranking. It then considers the remaining ranked
permitted items in order. A ranked item that does not fit is recorded as an
omission and Core considers the next candidate. Ranking is advisory. It
supplies order, while the grant and obligations determine admissibility and
coverage. A caller may pass K4's `Ranking.ordered_ids` after mapping its ranked candidates
to the same locally authorized evidence aliases.

For local expansion, pass `expand(ids)` and a positive
`max_expansion_rounds` up to eight. Each call sees only explicitly
referenced, unresolved IDs in the active grant. Return newly verified whole
items for a subset of those IDs. Core stops on no progress, exhaustion or
a callback failure. Supply the refreshed evidence again for final
validation so the product can apply its current scope and integrity checks.

## Preview and final validation

1. Call `select(request, measure_preview=...)`. Use a fresh isolated
   sanitizer for each preview trial. If exact preview measurement is
   unavailable, omit the callback. Represent unknown plan, schema or
   diagnostic components as `None` in `StageData`. Without a measurement,
   the result marks the wire budget as unmeasured. Ranked optional candidates
   in that preview have passed the raw limits and still need exact wire checks.
2. Rebuild `StageRequest` from the current product grant, evidence,
   obligations, stage data and route. Call
   `validate(current_request, preview, measure_final=...)` immediately
   before sending. Use the live task sanitizer and the complete encoded
   wire. When a deferred component becomes known, generate a new preview
   for the completed request or validate an exact, ordered tuple of
   `SelectionRef` values independently. Core checks scope, coverage, full
   digests and limits again.
3. Use `result.wire` only on `ready`, together with the product's native
   approval and sealed final-boundary output. End the stage on `hold`
   or `no_change`. A `provisional` result requires the remaining data
   or measurement before dispatch. Passing a previous hold to `validate`
   rechecks the current request and supplied references and always holds.
   If they otherwise agree, `preview_mismatch` requests a fresh preview.
   This path never measures or releases a packet.

`WireMeasurement` accepts the exact encoded, sanitized bytes for the
request. It also accepts the disjoint lengths of encoded framing, plan,
schemas and diagnostics. Core reports the remainder as evidence bytes.
Use the host's encoding and transport format to attribute those lengths.
Raw bytes and the largest raw item are reported separately. Apply the
strictest byte ceilings from the stage and approved route. If the route
sets an exact input token ceiling, the final measurement needs the exact
token count. Report advisory estimates separately with their estimator ID.

By default, a measured preview binds the final byte digest as well as the
stage, route, obligations, selected item digests and exact size breakdown.
If isolated sanitization generates different aliases by design, return
`stable_bytes=False` for the preview. Core then binds sizes and known stage
inputs. The host must still measure the exact live sanitized bytes and
dispatch the same bytes. A changed measured size, known stage input, route,
limit or selected digest holds. If a native filter can determine only that
its capacity was exceeded, the callback can raise `WireCapacity()` for
that specific outcome. Other callback failures hold the stage with a fixed
diagnostic.

### Final privacy boundary

This synthetic example uses a P3 model packet with no attachments and
treats its complete JSON body as evidence for attribution. In a composed
request, the host must account for every wire component and keep the
prepared object from the final measurement for dispatch.

```python
from sensei_core.context import packing as pack
from sensei_core.privacy import Boundary, PrivacyError, PrivacySession

request = pack.StageRequest(
    "design",
    evidence=(pack.Evidence("entry", b"Hello, demo@example.org"),),
    obligations=(pack.Obligation("whole-input", ("entry",)),),
    permitted_ids=("entry",),
    ranked_ids=(),
    limits=pack.StageLimits(raw_bytes=64, per_item_bytes=64, wire_bytes=512),
    route="example-route",
)


def prepare(packet, boundary, capacity):
    try:
        return boundary.prepare(
            "model", {"inputs": [item.body.decode("utf-8") for item in packet.items]},
            route=packet.route, attempt=1, capacity=capacity,
        )
    except PrivacyError as error:
        if str(error) == "filtered_capacity":
            raise pack.WireCapacity() from None
        raise


def check_stage(current, sink):
    capacity = current.limits.wire_bytes

    def measure_preview(packet):
        with PrivacySession() as isolated:
            candidate = prepare(packet, Boundary(isolated), capacity)
            return pack.WireMeasurement(candidate.body, stable_bytes=False)

    preview = pack.select(current, measure_preview=measure_preview)
    with PrivacySession() as task:
        boundary = Boundary(task)
        prepared = None

        def measure_final(packet):
            nonlocal prepared
            prepared = prepare(packet, boundary, capacity)
            return pack.WireMeasurement(prepared.body)

        result = pack.validate(current, preview, measure_final=measure_final)
        if result.state == "ready" and result.wire == prepared.body:
            boundary.dispatch(
                prepared, channel="model", route=current.route, attempt=1, sink=sink,
            )
        return pack.explain(result)


report = check_stage(request, sink=lambda wire: None)
assert report["state"] == "ready"
```

The callback is the trust boundary for payload assembly. Only the product
knows how to map whole evidence and other permitted fields to the transport
and whether the final serializer includes all of them. The result report
omits raw bodies, stage contents, exact wire and exception text. Keep
selection digests and aliases local unless the product approves their release.

## Local operator commands

The CLI reads one bounded version 1 JSON document from stdin. For this
standalone example the host provides no wire callback. The preview emits
the selected references and their digests, coverage, omissions, byte limits
and the actions required for final validation.

```sh
sensei-core context select --json <<'JSON'
{
  "version": 1,
  "stage": "design",
  "evidence": [{"id": "entry", "body": "synthetic whole file"}],
  "obligations": [{"id": "entry-required", "evidence_ids": ["entry"]}],
  "permitted_ids": ["entry"],
  "ranked_ids": [],
  "limits": {"raw_bytes": 32, "per_item_bytes": 32, "wire_bytes": 128}
}
JSON
```

`context explain --json` can explain the same inputs or a supplied
`selected` array. Copy the `selected` array from a preview into the
original document for `context validate --json`. The CLI validates
scope, integrity and coverage. Final wire qualification uses the library
with the host's live boundary. To see a hold, add a required obligation
with `"kind":"policy"` and `"evidence_ids":[]` to the example.
The command returns a `missing_policy` reason and exits 1. Malformed
input exits 2 with a fixed diagnostic.

Roll back by disabling the product's caller integration and continuing
through its existing native selection and privacy checks.
