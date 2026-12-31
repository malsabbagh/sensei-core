"""Pack whole stage inputs and independently check the final host wire."""

from __future__ import annotations

from dataclasses import asdict
from hashlib import sha256

from ._packing_records import (
    Coverage,
    Evidence,
    Obligation,
    PackingError,
    PackingResult,
    Reason,
    SelectionRef,
    StageData,
    StageLimits,
    StagePacket,
    StageRequest,
    TokenEstimate,
    WireCapacity,
    WireMeasurement,
    _PreviewBinding,
    is_tuple,
    require,
)

__all__ = [
    "Evidence", "Obligation", "PackingError", "PackingResult", "SelectionRef",
    "StageData", "StageLimits", "StagePacket", "StageRequest", "TokenEstimate",
    "WireCapacity", "WireMeasurement", "add_cli", "explain", "select", "validate",
]

_REMEDIES = {
    "missing_evidence": "Supply the missing evidence through the existing grant.",
    "missing_policy": "Supply a verified applicable policy through the existing grant.",
    "inaccessible_evidence": "Resolve access through the native grant and review the task again.",
    "ambiguous_evidence": "Resolve the ambiguity with independently verified evidence.",
    "stale_evidence": "Refresh the evidence at the task source revision and verify its digest.",
    "unsupported_evidence": "Supply evidence from a supported and authorized source.",
    "outside_scope": "Resolve the scope mismatch through the native task authority.",
    "policy_contradiction": "Revise the task to satisfy the verified policy.",
    "native_hold": "Resolve the product's independent hold before starting the stage.",
    "unverified_existing_fix": "Verify the existing fix against the task obligations.",
    "per_item_budget": "Use a stage that can carry the complete required item.",
    "raw_budget": "Replan the stage around complete inputs within the existing source budget.",
    "wire_budget": "Replan the stage around complete inputs within the existing wire budget.",
    "route_source_budget": "Replan the stage within the approved route's source budget.",
    "route_wire_budget": "Replan the stage within the approved route's wire budget.",
    "route_token_budget": "Replan the stage within the approved route's input token budget.",
    "exact_tokens_required": "Supply the exact input token count for the approved route.",
    "preview_pending": "Revalidate the complete sanitized request immediately before dispatch.",
    "wire_unmeasured": "Measure the exact final sanitized request at the host boundary.",
    "stage_data_pending": "Supply the final plan, schemas and diagnostics before dispatch.",
    "wire_measurement_failed": "Resolve the host filter or serializer failure before retrying.",
    "expansion_failed": "Resolve the local evidence lookup failure within the existing grant.",
    "expansion_limit": "Resolve missing mandatory evidence within the existing grant.",
    "required_item_unselected": "Include the complete verified mandatory input.",
    "unavailable_item": "Use a complete, current and permitted input.",
    "selection_mismatch": "Create a new preview for the current whole-item selection.",
    "preview_mismatch": "Create a new preview for the current stage and remeasure its final wire.",
}


def _index(request):
    require(type(request) is StageRequest)
    return {item.id: item for item in request.evidence}


def _status(item_id, evidence, permitted):
    if item_id not in permitted:
        return "outside_scope"
    item = evidence.get(item_id)
    return "missing" if item is None else item.status


def _coverage(request, evidence, permitted, selected=None):
    rows = []
    for obligation in request.obligations:
        links = []
        for item_id in obligation.evidence_ids:
            status = _status(item_id, evidence, permitted)
            if status == "verified" and selected is not None and item_id not in selected:
                status = "not_selected"
            links.append((item_id, status))
        status = "unmet"
        if links and all(status == "verified" for _, status in links):
            status = "contradicted" if obligation.contradicted else "covered"
        rows.append(Coverage(obligation.id, obligation.kind, obligation.required, status,
                             tuple(links)))
    return tuple(rows)


def _mandatory_reasons(coverage):
    reasons = []
    for row in coverage:
        if not row.required or row.status == "covered":
            continue
        if row.status == "contradicted":
            reasons.append(Reason("policy_contradiction", obligation_id=row.obligation_id))
            continue
        missing = "missing_policy" if row.kind == "policy" else "missing_evidence"
        if not row.evidence:
            reasons.append(Reason(missing, obligation_id=row.obligation_id))
        for item_id, status in row.evidence:
            if status == "verified":
                continue
            code = {
                "missing": missing,
                "not_selected": "required_item_unselected",
                "outside_scope": "outside_scope",
            }.get(status, f"{status}_evidence")
            reasons.append(Reason(code, item_id, row.obligation_id))
    return tuple(reasons)


def _native_reasons(request, coverage):
    if request.native_outcome == "hold":
        return (Reason("native_hold"),)
    if request.native_outcome == "no_change" and not any(
        row.kind == "existing_fix" and row.status == "covered" for row in coverage
    ):
        return (Reason("unverified_existing_fix"),)
    return ()


def _required(request):
    return tuple(dict.fromkeys(
        item_id for obligation in request.obligations if obligation.required
        for item_id in obligation.evidence_ids
    ))


def _expand(request, evidence, permitted, lookup, max_rounds):
    rounds = 0
    reasons = ()
    while lookup is not None:
        coverage = _coverage(request, evidence, permitted)
        if any(row.status == "contradicted" for row in coverage):
            break
        unresolved = tuple(dict.fromkeys(
            item_id for row in coverage if row.required or row.kind == "existing_fix"
            for item_id, status in row.evidence if status in ("missing", "ambiguous", "stale")
        ))
        if not unresolved:
            break
        if rounds >= max_rounds:
            reasons = (Reason("expansion_limit"),)
            break
        rounds += 1
        try:
            additions = lookup(unresolved)
            require(is_tuple(additions, lambda item: type(item) is Evidence))
            ids = {item.id for item in additions}
            require(len(ids) == len(additions) and ids <= set(unresolved))
            for item in additions:
                prior = evidence.get(item.id)
                if prior is not None:
                    require(prior.kind == item.kind)
                    if prior.expected_sha256 is not None:
                        require(prior.expected_sha256 == item.digest)
        except Exception:  # noqa: BLE001 - Withhold host callback inputs and errors.
            return rounds, (Reason("expansion_failed"),)
        verified = tuple(item for item in additions if item.status == "verified")
        if not verified:
            break
        evidence.update((item.id, item) for item in verified)
    return rounds, reasons


def _raw_reasons(items, limits, raw_bytes):
    reasons = [
        Reason("per_item_budget", item.id) for item in items
        if len(item.body) > limits.per_item_bytes
    ]
    if raw_bytes > limits.raw_bytes:
        reasons.append(Reason("raw_budget"))
    if limits.route_source_bytes is not None and raw_bytes > limits.route_source_bytes:
        reasons.append(Reason("route_source_budget"))
    return tuple(reasons)


def _wire_reasons(measurement, limits, *, final=False):
    reasons = []
    size = len(measurement.wire)
    if size > limits.wire_bytes:
        reasons.append(Reason("wire_budget"))
    if limits.route_wire_bytes is not None and size > limits.route_wire_bytes:
        reasons.append(Reason("route_wire_budget"))
    if limits.route_input_tokens is not None:
        if measurement.input_tokens is None and final:
            reasons.append(Reason("exact_tokens_required"))
        elif (measurement.input_tokens is not None
              and measurement.input_tokens > limits.route_input_tokens):
            reasons.append(Reason("route_token_budget"))
    return tuple(reasons)


def _measure(request, items, callback):
    if callback is None:
        return None, ()
    try:
        measurement = callback(StagePacket(request.stage, items, request.data, request.route))
        require(type(measurement) is WireMeasurement)
    except WireCapacity:
        return None, (Reason("wire_budget"),)
    except Exception:  # noqa: BLE001 - Withhold host callback inputs and errors.
        return None, (Reason("wire_measurement_failed"),)
    return measurement, ()


def _result(request, state, coverage, *, items=(), omissions=(), reasons=(),
            measurement=None, rounds=0, binding=None):
    sizes = tuple(len(item.body) for item in items)
    return PackingResult(
        request.stage, state, tuple(map(SelectionRef.from_evidence, items)),
        coverage, tuple(omissions), tuple(reasons), request.limits,
        sum(sizes), max(sizes, default=0),
        wire_sizes=None if measurement is None else measurement.sizes,
        input_tokens=None if measurement is None else measurement.input_tokens,
        estimate=None if measurement is None else measurement.estimate,
        expansion_rounds=rounds,
        route=request.route,
        wire=measurement.wire if state == "ready" else None,
        _binding=binding,
    )


def _bind(request, coverage, items, measurement):
    return _PreviewBinding(
        request.stage, request.route, tuple(map(SelectionRef.from_evidence, items)),
        request.limits, request.obligations, request.data.digests,
        tuple(row for row in coverage if row.required),
        None if measurement is None else measurement.sizes,
        sha256(measurement.wire).hexdigest() if measurement and measurement.stable_bytes else None,
        None if measurement is None else measurement.input_tokens,
    )


def select(request: StageRequest, *, measure_preview=None, expand=None, max_expansion_rounds=0):
    """Reserve mandatory evidence, then consider optional items in host rank order.

    Each preview measurement must use an isolated filter session. The optional
    lookup receives only unresolved, already permitted IDs.
    """
    evidence = _index(request)
    permitted = frozenset(request.permitted_ids)
    require(type(max_expansion_rounds) is int and 0 <= max_expansion_rounds <= 8)
    require(expand is None or callable(expand))
    require(measure_preview is None or callable(measure_preview))
    if request.native_outcome == "hold":
        coverage = _coverage(request, evidence, permitted)
        return _result(request, "hold", coverage, reasons=_native_reasons(request, coverage))

    rounds, expansion_reasons = _expand(request, evidence, permitted, expand, max_expansion_rounds)
    coverage = _coverage(request, evidence, permitted)
    reasons = (*_mandatory_reasons(coverage), *_native_reasons(request, coverage), *expansion_reasons)
    if reasons:
        return _result(request, "hold", coverage, reasons=reasons, rounds=rounds)
    if request.native_outcome == "no_change":
        return _result(request, "no_change", coverage, rounds=rounds)

    required = _required(request)
    items = tuple(evidence[item_id] for item_id in required)
    selected = set(required)
    raw_bytes = sum(len(item.body) for item in items)
    reasons = _raw_reasons(items, request.limits, raw_bytes)
    if reasons:
        return _result(request, "hold", coverage, items=items, reasons=reasons, rounds=rounds)

    measure_preview = measure_preview if request.data.complete else None
    measurement, reasons = _measure(request, items, measure_preview)
    if measurement is not None:
        reasons = _wire_reasons(measurement, request.limits)
    if reasons:
        return _result(request, "hold", coverage, items=items, reasons=reasons,
                       measurement=measurement, rounds=rounds)

    omissions = []
    for item_id in request.ranked_ids:
        if item_id in selected:
            continue
        status = _status(item_id, evidence, permitted)
        if status != "verified":
            omissions.append(Reason(status if status == "outside_scope" else f"{status}_evidence",
                                    item_id))
            continue
        item = evidence[item_id]
        next_raw = raw_bytes + len(item.body)
        reasons = _raw_reasons((item,), request.limits, next_raw)
        if not reasons:
            next_measurement, failure = _measure(request, (*items, item), measure_preview)
            if failure == (Reason("wire_budget"),):
                omissions.append(Reason("wire_budget", item_id))
                continue
            if failure:
                return _result(request, "hold", coverage, items=items, omissions=omissions,
                               reasons=failure, measurement=measurement, rounds=rounds)
            if next_measurement is not None:
                reasons = _wire_reasons(next_measurement, request.limits)
        if reasons:
            omissions.extend(Reason(reason.code, item_id) for reason in reasons)
            continue
        items = (*items, item)
        selected.add(item_id)
        raw_bytes = next_raw
        measurement = next_measurement

    ranked = frozenset(request.ranked_ids)
    for item_id in request.permitted_ids:
        if item_id not in selected and item_id not in ranked:
            omissions.append(Reason("unranked_optional", item_id))

    coverage = _coverage(request, evidence, permitted, selected)
    binding = _bind(request, coverage, items, measurement)
    pending = (Reason("preview_pending"),)
    if not request.data.complete:
        pending += (Reason("stage_data_pending"),)
    if measurement is None:
        pending += (Reason("wire_unmeasured"),)
    return _result(request, "provisional", coverage, items=items, omissions=omissions,
                   reasons=pending, measurement=measurement, rounds=rounds, binding=binding)


def _binding_matches(binding, request, coverage, refs):
    return (
        binding.stage == request.stage
        and binding.route == request.route
        and binding.selected == refs
        and binding.limits == request.limits
        and binding.obligations == request.obligations
        and binding.coverage == tuple(row for row in coverage if row.required)
        and binding.data_digests == request.data.digests
    )


def _measurement_matches(binding, measurement):
    return (
        (binding.sizes is None or binding.sizes == measurement.sizes)
        and (binding.input_tokens is None or binding.input_tokens == measurement.input_tokens)
        and (binding.wire_digest is None
             or binding.wire_digest == sha256(measurement.wire).hexdigest())
    )


def validate(request: StageRequest, selection: PackingResult | tuple[SelectionRef, ...],
             *, measure_final=None):
    """Check explicit whole-item references against current native inputs.

    A successful final callback leaves the exact checked bytes in result.wire.
    Send only those bytes, immediately and with the product's independent gate.
    """
    evidence = _index(request)
    require(measure_final is None or callable(measure_final))
    permitted = frozenset(request.permitted_ids)
    binding = None
    omissions = ()
    held = False
    if type(selection) is PackingResult:
        require(selection.state in ("provisional", "no_change", "hold"), "invalid_selection")
        held = selection.state == "hold"
        if not held:
            binding = selection._binding
            omissions = selection.omissions
        refs = selection.selected
    else:
        refs = selection
    require(is_tuple(refs, lambda ref: type(ref) is SelectionRef), "invalid_selection")
    selected = {ref.id for ref in refs}
    require(len(refs) == len(selected), "invalid_selection")

    coverage = _coverage(request, evidence, permitted)
    reasons = (*_mandatory_reasons(coverage), *_native_reasons(request, coverage))
    if reasons:
        return _result(request, "hold", coverage, omissions=omissions, reasons=reasons)
    no_change = request.native_outcome == "no_change"
    if not no_change and type(selection) is PackingResult and selection.state == "no_change":
        return _result(request, "hold", coverage, reasons=(Reason("preview_mismatch"),))

    items = []
    for ref in refs:
        status = _status(ref.id, evidence, permitted)
        if status != "verified":
            code = "outside_scope" if status == "outside_scope" else "unavailable_item"
            reasons += (Reason(code, ref.id),)
        elif ref != SelectionRef.from_evidence(evidence[ref.id]):
            reasons += (Reason("selection_mismatch", ref.id),)
        else:
            items.append(evidence[ref.id])
    items = tuple(items)
    selected_coverage = _coverage(request, evidence, permitted, {item.id for item in items})
    if held:
        # Holds are terminal. Report current diagnostics without reusing prior
        # request data or letting a formerly held packet reach the finalizer.
        return _result(request, "hold", selected_coverage, reasons=reasons or (Reason("preview_mismatch"),))
    if binding is not None and not _binding_matches(binding, request, selected_coverage, refs):
        reasons += (Reason("preview_mismatch"),)
    if no_change:
        if reasons:
            return _result(request, "hold", coverage, omissions=omissions, reasons=reasons)
        return _result(request, "no_change", coverage)

    coverage = selected_coverage
    reasons += _mandatory_reasons(coverage)
    reasons += _raw_reasons(items, request.limits, sum(len(item.body) for item in items))
    if reasons:
        return _result(request, "hold", coverage, items=items, omissions=omissions, reasons=reasons)
    if not request.data.complete or measure_final is None:
        pending = []
        if not request.data.complete:
            pending.append(Reason("stage_data_pending"))
        if measure_final is None:
            pending.append(Reason("wire_unmeasured"))
        return _result(request, "provisional", coverage, items=items, omissions=omissions,
                       reasons=pending,
                       binding=binding or _bind(request, coverage, items, None))

    measurement, reasons = _measure(request, items, measure_final)
    if measurement is not None:
        reasons = _wire_reasons(measurement, request.limits, final=True)
        if binding is not None and not _measurement_matches(binding, measurement):
            reasons += (Reason("preview_mismatch"),)
    return _result(request, "hold" if reasons else "ready", coverage, items=items,
                   omissions=omissions, reasons=reasons, measurement=measurement)


def explain(result: PackingResult) -> dict:
    """Produce machine-readable local diagnostics without bodies or wire bytes."""
    require(type(result) is PackingResult)

    def reason_record(reason):
        row = {k: v for k, v in asdict(reason).items() if v is not None}
        if reason.code in _REMEDIES:
            row["remedy"] = _REMEDIES[reason.code]
        return row

    wire = None
    if result.wire_sizes is not None:
        total, framing, plan, schema, diagnostics = result.wire_sizes
        wire = {"total": total, "framing": framing, "plan": plan, "schemas": schema,
                "diagnostics": diagnostics, "evidence": total - framing - plan - schema - diagnostics}
    return {
        "version": 1,
        "stage": result.stage,
        "route": result.route,
        "state": result.state,
        "selected": [asdict(ref) for ref in result.selected],
        "coverage": [asdict(row) for row in result.coverage],
        "omissions": [reason_record(reason) for reason in result.omissions],
        "reasons": [reason_record(reason) for reason in result.reasons],
        "used": {
            "raw_bytes": result.raw_bytes,
            "largest_item_bytes": result.largest_item_bytes,
            "wire_bytes": wire,
            "input_tokens": result.input_tokens,
        },
        "limits": asdict(result.limits),
        "token_estimate": None if result.estimate is None else asdict(result.estimate),
        "expansion_rounds": result.expansion_rounds,
    }


def add_cli(commands):
    """Register the context CLI on the Core command parser."""
    from ._packing_cli import add_cli as register

    register(commands)
