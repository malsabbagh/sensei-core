"""Synthetic coverage, exact wire and pre-dispatch integration cases."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from sensei_core.cli import Parser
from sensei_core.context import Candidate, RankBudget, RankPolicy, rank_evidence
from sensei_core.context import packing as pack


def encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def measure(packet):
    items = encode({item.id: item.body.decode("utf-8") for item in packet.items})
    plan, schemas, diagnostics = [encode(value.decode("utf-8"))
                                 for value in packet.data.components]
    framing = (b"[", b",", b",", b",", b"]")
    wire = framing[0] + items + framing[1] + plan + framing[2] + schemas
    wire += framing[3] + diagnostics + framing[4]
    return pack.WireMeasurement(
        wire, framing_bytes=sum(map(len, framing)), plan_bytes=len(plan),
        schema_bytes=len(schemas), diagnostic_bytes=len(diagnostics),
        estimate=pack.TokenEstimate(2, "synthetic-estimate"),
    )


def request(**overrides):
    default = {
        "stage": "design",
        "evidence": (
            pack.Evidence("entry", 'say("λ")\n'.encode()),
            pack.Evidence("target", b"new target", kind="new_target"),
            pack.Evidence("policy", b"example policy", kind="fact"),
            pack.Evidence("large", b"x" * 120),
            pack.Evidence("extra", b"ok"),
        ),
        "obligations": (
            pack.Obligation("entry-and-target", ("entry", "target")),
            pack.Obligation("require-rule", ("policy",), kind="policy"),
        ),
        "permitted_ids": ("entry", "target", "policy", "large", "extra"),
        "ranked_ids": ("large", "extra", "outside"),
        "limits": pack.StageLimits(512, 512, 512),
        "data": pack.StageData(b"plan", b"schema", b"diagnostics"),
        "route": "local-model",
    }
    return pack.StageRequest(**(default | overrides))


def codes(result):
    return {reason.code for reason in result.reasons}


def item_ids(result):
    return tuple(item.id for item in result.selected)


def send_if_ready(result, sink):
    if result.state == "ready":
        sink(result.wire)


class PackingTests(unittest.TestCase):
    def test_exact_sanitized_wire_fit_then_one_byte_over(self):
        case = request(ranked_ids=())
        prior = pack.select(case, measure_preview=measure)
        size = pack.explain(prior)["used"]["wire_bytes"]["total"]
        self.assertGreater(size, prior.raw_bytes)
        case = replace(case, limits=replace(case.limits, wire_bytes=size))
        preview = pack.select(case, measure_preview=measure)
        self.assertEqual(preview.state, "provisional")
        self.assertIsNone(preview.wire)
        final = pack.validate(case, preview, measure_final=measure)
        self.assertEqual(final.state, "ready")
        self.assertIn(b"\\u03bb", final.wire)
        self.assertEqual(len(final.wire), size)
        used = pack.explain(final)["used"]["wire_bytes"]
        self.assertEqual(used["total"], sum(value for key, value in used.items() if key != "total"))
        self.assertEqual(used["plan"], len(encode("plan")))
        self.assertEqual(pack.explain(final)["token_estimate"]["estimator"], "synthetic-estimate")
        sink = Mock()
        send_if_ready(final, sink)
        sink.assert_called_once_with(final.wire)

        over = replace(case, limits=replace(case.limits, wire_bytes=size - 1))
        held = pack.select(over, measure_preview=measure)
        self.assertEqual(held.state, "hold")
        self.assertEqual(codes(held), {"wire_budget"})
        sink.reset_mock()
        send_if_ready(held, sink)
        sink.assert_not_called()

    def test_reserve_whole_required_items_and_consider_later_optional(self):
        case = request()
        chosen = pack.select(replace(case, ranked_ids=("extra",)), measure_preview=measure)
        case = replace(case, limits=replace(case.limits, wire_bytes=chosen.wire_sizes[0]))
        result = pack.select(case, measure_preview=measure)
        self.assertEqual(item_ids(result), ("entry", "target", "policy", "extra"))
        self.assertEqual(result.selected[1].kind, "new_target")
        self.assertEqual({(row.evidence_id, row.code) for row in result.omissions},
                         {("large", "wire_budget"), ("outside", "outside_scope")})
        expected = {item.id: sha256(item.body).hexdigest() for item in case.evidence}
        for ref in result.selected:
            self.assertEqual(ref.sha256, expected[ref.id])
        full = pack.select(request(ranked_ids=("large", "extra")), measure_preview=measure)
        self.assertEqual(set(item_ids(full)), set(case.permitted_ids))
        self.assertEqual(pack.validate(request(ranked_ids=("large", "extra")), full,
                                       measure_final=measure).state, "ready")

    def test_k4_rank_gaps_cannot_discard_required_whole_input(self):
        from test_k1 import _create, _graph

        sources = {
            "entry.py": b"def entry(): return 1\n",
            "peer.py": b"def peer(): return 2\n",
        }
        with TemporaryDirectory(prefix="sensei-k5-graph-") as temporary:
            root = Path(temporary) / "repo"
            graph = _graph(root, _create(root, sources), sources)
        files = {item.path: item for item in graph.files}
        peer, entry = files["peer.py"], files["entry.py"]
        ids = (entry.id, peer.id)
        ranked = rank_evidence(
            role="implementation", task="Improve entry.py",
            candidates=tuple(Candidate.from_file(item) for item in files.values()),
            mandatory_ids=(), graph=graph, budget=RankBudget(max_optional=1),
            policy=RankPolicy(frozenset(ids)),
        )
        self.assertEqual(ranked.ordered_ids, (entry.id,))
        case = request(
            evidence=tuple(pack.Evidence(item.id, sources[item.path],
                                         expected_sha256=item.evidence_digest)
                           for item in files.values()),
            obligations=(pack.Obligation("complete-peer", (peer.id,)),),
            permitted_ids=ids,
            ranked_ids=ranked.ordered_ids,
        )
        preview = pack.select(case, measure_preview=measure)
        self.assertEqual(item_ids(preview), (peer.id, entry.id))
        self.assertEqual(preview.selected[0].sha256, peer.evidence_digest)
        self.assertEqual(pack.validate(case, preview, measure_final=measure).state, "ready")

    def test_raw_and_route_byte_overruns_hold_before_measurement(self):
        for limits, expected in (
            (pack.StageLimits(512, 8, 512), "per_item_budget"),
            (pack.StageLimits(1, 512, 512), "raw_budget"),
            (pack.StageLimits(512, 512, 512, route_source_bytes=1), "route_source_budget"),
        ):
            with self.subTest(expected=expected):
                callback = Mock(side_effect=AssertionError)
                result = pack.select(request(limits=limits), measure_preview=callback)
                self.assertEqual(result.state, "hold")
                self.assertEqual(codes(result), {expected})
                callback.assert_not_called()
        route = request(limits=pack.StageLimits(512, 512, 512, route_wire_bytes=1))
        self.assertEqual(codes(pack.select(route, measure_preview=measure)), {"route_wire_budget"})

    def test_missing_ambiguous_stale_unsupported_and_scope_have_distinct_reasons(self):
        case = request()
        for item, expected in (
            (pack.Evidence("entry", quality="inaccessible"), "inaccessible_evidence"),
            (pack.Evidence("entry", quality="ambiguous"), "ambiguous_evidence"),
            (pack.Evidence("entry", quality="unsupported"), "unsupported_evidence"),
            (pack.Evidence("entry", b"updated", expected_sha256="0" * 64), "stale_evidence"),
            (pack.Evidence("entry", quality="missing"), "missing_evidence"),
        ):
            with self.subTest(expected=expected):
                changed = replace(case, evidence=(item, *case.evidence[1:]))
                result = pack.select(changed)
                self.assertEqual(result.state, "hold")
                self.assertEqual(codes(result), {expected})
                self.assertEqual(result.reasons[0].obligation_id, "entry-and-target")
        forbidden = replace(case, evidence=case.evidence[1:], permitted_ids=case.permitted_ids[1:])
        self.assertEqual(codes(pack.select(forbidden)), {"outside_scope"})
        with self.assertRaisesRegex(pack.PackingError, "^unpermitted_body$"):
            replace(case, permitted_ids=case.permitted_ids[1:])

    def test_only_verified_policy_can_establish_contradiction(self):
        case = request()
        conflict = replace(case.obligations[-1], contradicted=True)
        changed = replace(case, obligations=(case.obligations[0], conflict))
        callback = Mock(side_effect=AssertionError)
        held = pack.select(changed, measure_preview=callback)
        self.assertEqual(codes(held), {"policy_contradiction"})
        self.assertEqual(held.coverage[-1].status, "contradicted")
        missing = replace(changed, evidence=tuple(item for item in case.evidence
                                                  if item.id != "policy"))
        self.assertEqual(codes(pack.select(missing)), {"missing_policy"})
        unlinked = replace(changed, obligations=(case.obligations[0],
                                                  replace(conflict, evidence_ids=())))
        self.assertEqual(codes(pack.select(unlinked)), {"missing_policy"})
        callback.assert_not_called()

    def test_no_change_requires_native_decision_and_verified_fix(self):
        case = request(obligations=(pack.Obligation("fix", ("entry",), kind="existing_fix"),))
        self.assertEqual(pack.select(case).state, "provisional")
        native = replace(case, native_outcome="no_change")
        callback = Mock(side_effect=AssertionError)
        no_change = pack.select(native, measure_preview=callback)
        self.assertEqual(no_change.state, "no_change")
        self.assertIsNone(no_change.wire)
        self.assertEqual(pack.validate(native, no_change, measure_final=callback).state, "no_change")
        unknown = replace(native, obligations=())
        self.assertEqual(codes(pack.select(unknown)), {"unverified_existing_fix"})
        self.assertEqual(codes(pack.select(replace(native, native_outcome="hold"))), {"native_hold"})
        callback.assert_not_called()

    def test_terminal_hold_rechecks_current_inputs_without_releasing_a_packet(self):
        case = request(ranked_ids=())
        old = pack.select(replace(case, limits=replace(case.limits, wire_bytes=1)), measure_preview=measure)
        self.assertEqual(old.state, "hold")
        self.assertTrue(old.selected)
        changed = replace(case, evidence=(pack.Evidence("entry", b"changed"), *case.evidence[1:]))
        callback = Mock(side_effect=AssertionError)
        for current, expected in (
            (case, "preview_mismatch"),
            (changed, "selection_mismatch"),
            (replace(case, native_outcome="hold"), "native_hold"),
            (replace(case, obligations=(pack.Obligation("fix", ("entry",), kind="existing_fix"),),
                     native_outcome="no_change"), "preview_mismatch"),
        ):
            with self.subTest(reason=expected):
                result = pack.validate(current, old, measure_final=callback)
                self.assertEqual(result.state, "hold")
                self.assertIn(expected, codes(result))
                self.assertEqual(result.limits, current.limits)
                self.assertIsNone(result.wire)
                self.assertEqual(result.omissions, ())
        callback.assert_not_called()

    def test_no_change_rechecks_supplied_refs_and_preview_binding(self):
        case = request(obligations=(pack.Obligation("fix", ("entry",), kind="existing_fix"),))
        preview = pack.select(case, measure_preview=measure)
        native = replace(case, native_outcome="no_change")
        callback = Mock(side_effect=AssertionError)
        self.assertEqual(pack.validate(native, preview, measure_final=callback).state, "no_change")
        updated = replace(native, evidence=(pack.Evidence("entry", b"fixed"), *case.evidence[1:]))
        withdrawn = replace(
            native, permitted_ids=tuple(item_id for item_id in case.permitted_ids if item_id != "extra"),
            evidence=tuple(item for item in case.evidence if item.id != "extra"),
        )
        for current, selection, expected in (
            (updated, preview.selected, "selection_mismatch"),
            (withdrawn, preview.selected, "outside_scope"),
            (replace(native, route="other"), preview, "preview_mismatch"),
        ):
            with self.subTest(expected=expected):
                held = pack.validate(current, selection, measure_final=callback)
                self.assertEqual(held.state, "hold")
                self.assertIn(expected, codes(held))
                self.assertIsNone(held.wire)
        callback.assert_not_called()

    def test_final_independent_validation_checks_selection_grants_and_full_digests(self):
        case = request(ranked_ids=())
        preview = pack.select(case)
        self.assertEqual(codes(preview), {"preview_pending", "wire_unmeasured"})
        result = pack.validate(case, preview.selected, measure_final=measure)
        self.assertEqual(result.state, "ready")

        modified = replace(case, evidence=(pack.Evidence("entry", b"changed"), *case.evidence[1:]))
        withdrawn = replace(case, evidence=case.evidence[1:], permitted_ids=case.permitted_ids[1:])
        callback = Mock(side_effect=AssertionError)
        for current, refs, reason in (
            (case, preview.selected[1:], "required_item_unselected"),
            (modified, preview.selected, "selection_mismatch"),
            (withdrawn, preview.selected, "outside_scope"),
        ):
            with self.subTest(reason=reason):
                held = pack.validate(current, refs, measure_final=callback)
                self.assertEqual(held.state, "hold")
                self.assertIn(reason, codes(held))
                self.assertIsNone(held.wire)
        callback.assert_not_called()

    def test_preview_binding_detects_changed_route_data_selection_and_final_wire(self):
        case = request()
        preview = pack.select(case, measure_preview=measure)
        changed_preview = replace(preview, selected=preview.selected[:-1])
        for current, selection in (
            (replace(case, route="other"), preview),
            (replace(case, data=replace(case.data, plan=b"changed")), preview),
            (case, changed_preview),
            (replace(case, limits=replace(case.limits, wire_bytes=1000)), preview),
        ):
            callback = Mock(side_effect=AssertionError)
            final = pack.validate(current, selection, measure_final=callback)
            self.assertEqual(codes(final), {"preview_mismatch"})
            callback.assert_not_called()

        def corrupt(packet):
            original = measure(packet)
            return replace(original, wire=b"!" + original.wire[1:])

        held = pack.validate(case, preview, measure_final=corrupt)
        self.assertEqual(codes(held), {"preview_mismatch"})
        self.assertIsNone(held.wire)

    def test_deferred_input_is_provisional_and_final_overflow_holds(self):
        case = request(data=pack.StageData(plan=None), ranked_ids=())
        callback = Mock(side_effect=AssertionError)
        preview = pack.select(case, measure_preview=callback)
        self.assertEqual(codes(preview), {"preview_pending", "wire_unmeasured", "stage_data_pending"})
        self.assertEqual(pack.validate(case, preview, measure_final=callback).state, "provisional")
        callback.assert_not_called()
        final = replace(case, data=pack.StageData(plan=b"complete"))
        held = pack.validate(final, preview, measure_final=callback)
        self.assertEqual((held.state, codes(held)), ("hold", {"preview_mismatch"}))
        callback.assert_not_called()
        self.assertEqual(pack.validate(final, preview.selected, measure_final=measure).state, "ready")
        self.assertEqual(pack.validate(final, pack.select(final, measure_preview=measure),
                                       measure_final=measure).state, "ready")
        oversized = replace(case, data=pack.StageData(plan=b"x" * 600))
        held = pack.validate(oversized, preview.selected, measure_final=measure)
        self.assertEqual(codes(held), {"wire_budget"})
        sink = Mock()
        send_if_ready(held, sink)
        sink.assert_not_called()

    def test_unmeasured_optional_selection_remains_pending_until_exact_final_check(self):
        mandatory = request(ranked_ids=())
        mandatory_size = pack.select(mandatory, measure_preview=measure).wire_sizes[0]
        case = replace(mandatory, ranked_ids=("large",),
                       limits=replace(mandatory.limits, wire_bytes=mandatory_size))
        preview = pack.select(case)
        self.assertIn("large", item_ids(preview))
        self.assertEqual(preview.state, "provisional")
        self.assertIsNone(preview.wire_sizes)
        self.assertIn("wire_unmeasured", codes(preview))
        sink = Mock()
        send_if_ready(preview, sink)
        held = pack.validate(case, preview, measure_final=measure)
        self.assertEqual((held.state, codes(held)), ("hold", {"wire_budget"}))
        send_if_ready(held, sink)
        sink.assert_not_called()

    def test_measured_preview_holds_when_live_wire_exceeds_the_bound_limits(self):
        case = request(ranked_ids=())
        size = pack.select(case, measure_preview=measure).wire_sizes[0]
        case = replace(case, limits=replace(case.limits, wire_bytes=size, route_wire_bytes=size))
        preview = pack.select(case, measure_preview=measure)

        def expanded(packet):
            original = measure(packet)
            return replace(original, wire=original.wire + b" ")

        held = pack.validate(case, preview, measure_final=expanded)
        self.assertEqual(held.state, "hold")
        self.assertEqual(codes(held), {"wire_budget", "route_wire_budget", "preview_mismatch"})
        self.assertEqual(held.wire_sizes[0], size + 1)
        self.assertIsNone(held.wire)
        sink = Mock()
        send_if_ready(held, sink)
        sink.assert_not_called()

    def test_measured_preview_binds_attribution_and_exact_tokens(self):
        case = request(ranked_ids=())

        def measured(packet):
            return replace(measure(packet), input_tokens=9)

        preview = pack.select(case, measure_preview=measured)
        for change in ({"input_tokens": 8}, {"input_tokens": None}, {"plan_bytes": 0}):
            with self.subTest(change=change):
                held = pack.validate(case, preview,
                                     measure_final=lambda packet, change=change: replace(measured(packet), **change))
                self.assertEqual((held.state, codes(held)), ("hold", {"preview_mismatch"}))
                self.assertIsNone(held.wire)

    def test_estimates_do_not_satisfy_exact_token_limit(self):
        case = request(limits=pack.StageLimits(512, 512, 512, route_input_tokens=4))
        preview = pack.select(case, measure_preview=measure)
        self.assertEqual(codes(pack.validate(case, preview, measure_final=measure)),
                         {"exact_tokens_required"})

        def exact(packet):
            return replace(measure(packet), input_tokens=4, estimate=pack.TokenEstimate(99, "other"))

        self.assertEqual(pack.validate(case, preview, measure_final=exact).state, "ready")

    def test_bounded_expansion_only_reads_missing_permitted_ids(self):
        case = request()
        missing = replace(case, evidence=case.evidence[1:])
        lookup = Mock(return_value=(case.evidence[0],))
        preview = pack.select(missing, expand=lookup, max_expansion_rounds=1)
        self.assertEqual(preview.state, "provisional")
        lookup.assert_called_once_with(("entry",))
        self.assertEqual(preview.expansion_rounds, 1)
        self.assertEqual(pack.validate(case, preview, measure_final=measure).state, "ready")
        no_result = Mock(return_value=())
        held = pack.select(missing, expand=no_result, max_expansion_rounds=8)
        self.assertEqual(codes(held), {"missing_evidence"})
        no_result.assert_called_once_with(("entry",))
        outsider = Mock(return_value=(pack.Evidence("outside", b"not authorized"),))
        self.assertEqual(codes(pack.select(missing, expand=outsider, max_expansion_rounds=1)),
                         {"expansion_failed", "missing_evidence"})
        disallowed = replace(missing, permitted_ids=case.permitted_ids[1:])
        lookup.reset_mock()
        self.assertEqual(codes(pack.select(disallowed, expand=lookup, max_expansion_rounds=1)),
                         {"outside_scope"})
        lookup.assert_not_called()
        exhausted = replace(missing, evidence=missing.evidence[1:])
        self.assertIn("expansion_limit",
                      codes(pack.select(exhausted, expand=lookup, max_expansion_rounds=1)))

    def test_callback_failure_emits_fixed_reason_without_payload(self):
        case = request()
        callback = Mock(side_effect=RuntimeError("synthetic hidden input"))
        held = pack.select(case, measure_preview=callback)
        self.assertEqual(codes(held), {"wire_measurement_failed"})
        self.assertNotIn("synthetic hidden input", json.dumps(pack.explain(held)))
        self.assertIsNone(held.wire)


class BoundaryPackingTests(unittest.TestCase):
    def test_isolated_privacy_preview_and_native_final_boundary(self):
        from sensei_core.privacy import Boundary, PrivacySession

        raw = b"avery@example.org"
        case = request(
            evidence=(pack.Evidence("entry", raw),),
            obligations=(pack.Obligation("entry", ("entry",)),),
            permitted_ids=("entry",),
            ranked_ids=(),
        )
        with PrivacySession() as task:
            boundary = Boundary(task)
            prepared = None

            def prepare(packet, active_boundary):
                return active_boundary.prepare(
                    "model", {"inputs": [item.body.decode() for item in packet.items]},
                    route=packet.route, attempt=1, capacity=case.limits.wire_bytes,
                )

            def preview_measure(packet):
                with PrivacySession() as isolated:
                    candidate = prepare(packet, Boundary(isolated))
                    return pack.WireMeasurement(candidate.body, stable_bytes=False)

            def final_measure(packet):
                nonlocal prepared
                prepared = prepare(packet, boundary)
                return pack.WireMeasurement(prepared.body)

            preview = pack.select(case, measure_preview=preview_measure)
            self.assertGreater(preview.wire_sizes[0], len(raw))
            self.assertTrue(task.sanitize("spare@example.org").endswith("-1]"))
            final = pack.validate(case, preview, measure_final=final_measure)
            self.assertEqual(final.state, "ready")
            self.assertEqual(final.wire, prepared.body)
            self.assertNotIn(raw, final.wire)
            self.assertIn(b"-2]", final.wire)

            sink = Mock()
            boundary.dispatch(prepared, channel="model", route=case.route, attempt=1, sink=sink)
            sink.assert_called_once_with(final.wire)
            too_small = replace(case, limits=replace(case.limits, wire_bytes=preview.wire_sizes[0]-1))
            held = pack.select(too_small, measure_preview=preview_measure)
            self.assertEqual(codes(held), {"wire_budget"})
            sink.reset_mock()
            send_if_ready(held, sink)
            sink.assert_not_called()

    def test_wire_capacity_signal_only_omits_optional_capacity_failure(self):
        case = request()

        def bounded(packet):
            if any(item.id == "large" for item in packet.items):
                raise pack.WireCapacity
            return measure(packet)

        result = pack.select(case, measure_preview=bounded)
        self.assertEqual(item_ids(result), ("entry", "target", "policy", "extra"))
        self.assertIn(("large", "wire_budget"),
                      {(reason.evidence_id, reason.code) for reason in result.omissions})


class PackingCliTests(unittest.TestCase):
    def invoke(self, action, data):
        parser = Parser()
        pack.add_cli(parser.add_subparsers(required=True))
        args = parser.parse_args(["context", action, "--json"])
        out, err = io.StringIO(), io.StringIO()
        with patch("sys.stdin", io.TextIOWrapper(io.BytesIO(data))), redirect_stdout(out), \
                redirect_stderr(err):
            status = args.handler(args)
        return status, out.getvalue(), err.getvalue()

    def test_select_explain_validate_and_safe_negative_case(self):
        case = {
            "version": 1,
            "stage": "design",
            "evidence": [{"id": "example", "body": "synthetic whole file"}],
            "permitted_ids": ["example"],
            "ranked_ids": [],
            "obligations": [{"id": "entry", "evidence_ids": ["example"]}],
            "limits": {"raw_bytes": 32, "per_item_bytes": 32, "wire_bytes": 100},
        }
        status, output, error = self.invoke("select", encode(case))
        self.assertEqual((status, error), (0, ""))
        result = json.loads(output)
        self.assertNotIn("synthetic whole file", output)
        self.assertEqual(result["state"], "provisional")
        case["selected"] = result["selected"]
        for action in ("explain", "validate"):
            status, output, error = self.invoke(action, encode(case))
            self.assertEqual((status, error), (0, ""))
            self.assertEqual(json.loads(output)["state"], "provisional")
        case["selected"] = []
        status, output, error = self.invoke("validate", encode(case))
        self.assertEqual((status, error), (1, ""))
        self.assertEqual(json.loads(output)["state"], "hold")
        status, output, error = self.invoke(
            "select", b'{"hidden-canary":true,"hidden-canary":false}',
        )
        self.assertEqual((status, output, error), (2, "", '{"reason":"invalid_context_input"}\n'))


if __name__ == "__main__":
    unittest.main()
