"""Exercise the four installed host opt-in route hooks against Core L1 and U1."""

import hashlib
import json
import sys
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlsplit

_MODEL = "fixture-model"
_RUN = "fixture-run"
_STAGE = "primary"
_BYTES = 4096
_RATE_VERSION = "fixture-usd-v1"
_PRICE = "0.001840"
_RATES = {
    "input": "0.000010", "cached_input": "0.000002",
    "output": "0.000020", "reasoning": "0.000020",
}
_COUNTS = {
    "input_tokens": 100, "cached_input_tokens": 20, "output_tokens": 50, "reasoning_tokens": 10,
}
_UNITS = {
    "input": 100, "cached_input": 20, "output": 50, "reasoning": 10,
    "cached_in_input": True, "reasoning_in_output": True,
}
_FIXTURES = {
    "code": ("openai", "https://code.fixture.invalid/v1/responses", True),
    "manager": ("openai-compatible", "https://manager.fixture.invalid/v1/chat/completions", True),
    "review": ("ollama", "http://127.0.0.1:18121/api/generate", False),
    "qa": ("local-ollama", "http://127.0.0.1:18122", True),
}


class ProofError(ValueError):
    """A fixed identifier safe for the public report."""


def _check(condition, reason):
    if not condition:
        raise ProofError(reason)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _origin(url):
    parsed = urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _held(action, exception, code, *, attribute="code"):
    try:
        action()
    except exception as error:
        _check(getattr(error, attribute, None) == code, "changed_route_wrong_refusal")
    else:
        raise ProofError("changed_route_accepted")


class CoreCompatibility:
    """A local bridge between one approved synthetic host route and Core."""

    def __init__(self, product):
        from sensei_core.providers import Registry

        self.provider, self.endpoint, self.schemas = _FIXTURES[product]
        self.approvals = 0
        self.refusals = 0
        self.registry = Registry.from_document({
            "version": 1,
            "profiles": [{
                "provider": self.provider, "model": _MODEL, "mode": "api", "requires_network": True,
                "endpoint": {"ref": "fixture-endpoint", "url": self.endpoint},
                "schemas": self.schemas, "tools": False, "reasoning": [],
                "limits": {"max_input_bytes": _BYTES, "max_output_bytes": _BYTES, "max_output_tokens": 128},
            }],
        })

    def resolve(self, provider, model, mode, endpoint, *, schemas, limits=None, tools=False):
        from sensei_core.config import resolve
        from sensei_core.providers import RouteError, Selection, resolve_route

        endpoint_ref = "fixture-endpoint" if endpoint == self.endpoint else "out-of-scope"
        try:
            plan = resolve(invocation={
                "provider": provider, "endpoint_ref": endpoint_ref, "allow_network": True,
            })
            selection = Selection.from_document({
                "version": 1, "model": model, "mode": mode, "schemas": schemas,
                "tools": tools, "limits": limits or {},
            })
            route = resolve_route(
                self.registry, plan, selection, trusted_origins=(_origin(self.endpoint),),
                selection_source="native",
            )
        except RouteError:
            self.refusals += 1
            raise
        _check(route.profile.endpoint_url == endpoint and route.credential_ref is None,
               "core_route_identity_mismatch")
        self.approvals += 1


def _rate(provider):
    return {"provider": provider, "model": _MODEL, "rate_version": _RATE_VERSION,
            "currency": "USD", "per_token": _RATES}


def _receipt(product, provider, request, units):
    from sensei_core.usage import Receipt

    return Receipt.from_document({
        "version": 1, "operation": f"fixture-{product}", "event": request, "request": request,
        "product": product, "stage": _STAGE, "task": _RUN, "provider": provider, "model": _MODEL,
        "attempt": 1, "occurred_ms": 1000, "observed_ms": 1001,
        "source": "provider", "outcome": "confirmed", "units": units,
    })


def _compare_usage(receipt, observed_estimate=None):
    from sensei_core.usage import PriceBook, price, reconcile, rounded_amount

    _check(receipt.units.to_document() == _UNITS, "native_unit_mismatch")
    _check(reconcile([receipt, receipt]) == (receipt,), "core_replay_changed")
    _check(price(receipt).status == "unknown", "missing_charge_treated_as_free")
    estimate = replace(receipt, source="estimate", currency="USD", rate_version=_RATE_VERSION)
    cost = price(estimate, PriceBook.from_document({"version": 1, "rates": [_rate(receipt.provider)]}))
    _check(
        cost.status == "estimate" and cost.amount is not None and rounded_amount(cost.amount) == _PRICE,
        "core_estimate_mismatch",
    )
    if observed_estimate is not None:
        _check(Decimal(observed_estimate) == cost.amount, "native_estimate_mismatch")
    return {
        "units_match": True, "core_replay_neutral": True, "reported_charge": "unknown",
        "core_estimate_usd": _PRICE, "native_estimate_compared": observed_estimate is not None,
    }


def _code(core, directory):
    from code_sensei import provider_contracts as host
    from code_sensei.llm_routing import provider_resolution_request
    from code_sensei.store import Store
    from code_sensei.validation import canonical_bytes

    from sensei_core.privacy import require_clean as core_require_clean
    from sensei_core.usage import Receipt

    class Adapter:
        def resolve(self, request):
            capabilities = request["capabilities"]
            core.resolve(
                request["provider"], request["model"], request["mode"],
                request["origin"] + request["target"], schemas=capabilities["schemas"],
                tools=capabilities["tools"],
                limits={"max_output_tokens": request["options"]["max_output_tokens"]},
            )
            return request

        require_clean = staticmethod(core_require_clean)

    parts = urlsplit(core.endpoint)
    descriptor = provider_resolution_request(
        {"stage": "ImplementationPlanner", "provider": core.provider, "model": _MODEL,
         "requested_route": {"profile_id": "fixture-profile"}, "source": "fixture",
         "capabilities": ["plan"], "budget": {"max_output_tokens": {"effective": 128}}},
        transport="api", endpoint_profile="fixture-profile", origin=_origin(core.endpoint),
        target=parts.path, options={"max_output_tokens": 128},
    )
    with Store(directory / "code-state") as store, host.provider_session(
        store, run_id=_RUN, adapter=Adapter(), limits=host.DispatchLimits(1, _BYTES, _BYTES, 10),
        rates={"version": 1, "rates": [_rate(core.provider)]},
    ):
        initial = host.preflight_workflow(store, _RUN, [descriptor])
        _held(
            lambda: host.preflight_workflow(store, _RUN, [{**descriptor, "target": "/changed"}]),
            host.CodeSenseiError, "provider_contract_route_refused",
        )
        with store.transaction() as database:
            database.execute("INSERT INTO settings VALUES (?, ?)", (
                host.ledger_key(_RUN), canonical_bytes(initial).decode(),
            ))
        packet = {"request": {"url": core.endpoint, "body": {"model": _MODEL}}}
        with host.stage_attempt("ImplementationPlanner", "fixture-attempt"):
            intent = host.reserve(packet, descriptor=descriptor, input_bytes=32,
                                  timeout_seconds=1, response_bytes=_BYTES)
            _check(intent is not None, "code_intent_missing")
            intent.begin(packet)
            intent.finish("acknowledged", {"provider": core.provider, "usage": _COUNTS})
        evidence = host.inspect_provider_usage(store, _RUN)
    _check(evidence["acknowledged"] == 1 and len(evidence["effective_receipts"]) == 1,
           "code_receipt_missing")
    return _compare_usage(Receipt.from_document(evidence["effective_receipts"][0]), evidence["estimated_usd"])


def _manager(core, directory):
    from manager_sensei import planner_provider as host
    from manager_sensei.core import sha
    from manager_sensei.outbound_privacy import current_privacy, outbound_privacy
    from manager_sensei.planner_contracts import PlannerBudget, ResolvedStageRoute
    from manager_sensei.planner_transport import TransportResponse

    from sensei_core.privacy import PrivacySession

    class Capabilities:
        def confirm(self, request):
            endpoint = core.endpoint if (
                request.endpoint_profile == sha(core.endpoint)
                and request.origin == _origin(core.endpoint)
            ) else "https://changed.fixture.invalid"
            core.resolve(
                request.provider, request.model, request.transport, endpoint,
                schemas="json_object" in request.required,
                limits={"max_input_bytes": request.request_bytes,
                        "max_output_bytes": request.response_bytes},
            )
            return request.digest

    route = ResolvedStageRoute(
        stage="product", provider=core.provider, protocol="openai", model=_MODEL,
        endpoint=core.endpoint, api_key_env="FIXTURE_MANAGER_KEY", timeout_seconds=5,
        overridden=False,
    )
    budget = PlannerBudget(max_request_bytes=_BYTES, max_response_bytes=_BYTES)
    registered = host.route_request(route, budget, ())
    rates = host.Price(core.provider, _MODEL, "e" * 64, Decimal(10), Decimal(20), Decimal(2))
    privacy = PrivacySession()
    with (
        outbound_privacy(
            lambda: privacy, require_clean=privacy.require_clean, policy_sha256="a" * 64,
            check_access=lambda endpoint, paths: endpoint == core.endpoint and not paths,
        ),
        host.provider_integration(
            Capabilities(), policy_sha256="a" * 64, task_sha256="b" * 64,
            authorize=lambda request: request.digest == registered.digest, prices=(rates,),
        ),
    ):
        host_scope = host.current_provider()
        _check(host_scope is not None, "manager_scope_missing")
        host_scope.confirm(registered)
        changed = replace(route, endpoint=core.endpoint + "/changed")
        _held(lambda: host_scope.confirm(host.route_request(changed, budget, ())),
              host.ProviderRefusal, "planner_provider_refused")
        task = current_privacy()
        _check(task is not None, "manager_privacy_missing")
        packet = task.project({"prompt": "fixture"}, destination=core.endpoint)
        _check(not packet.changed, "manager_fixture_changed")
        wire = json.dumps(packet.value, separators=(",", ":")).encode()
        route_sha = route.execution_sha256(budget)
        intent = host_scope.reserve(registered, "fixture-operation", route.stage, 1, wire, route_sha)
        with host.bind_intent(intent):
            host.ensure_intent(route_sha, wire, _BYTES, consume=True)
        response = TransportResponse(
            text="fixture-only", response_bytes=12, observed_model=_MODEL, prompt_tokens=100,
            completion_tokens=50, total_tokens=150, cached_input_tokens=20, reasoning_tokens=10,
        )
        receipt = host.usage_record(intent, response)
    wrapped = {"provider_usage": receipt}
    native = host.usage_totals([wrapped, wrapped])
    _check(
        native["receipts"] == 1 and native["measured_tokens"] == 150
        and native["estimated_cost_usd"] is not None,
        "manager_native_replay_changed",
    )
    units = {to: receipt[key] for key, to in (
        ("input_tokens", "input"), ("cached_input_tokens", "cached_input"),
        ("output_tokens", "output"), ("reasoning_tokens", "reasoning"),
    )}
    units.update(cached_in_input=True, reasoning_in_output=True)
    return _compare_usage(_receipt("manager", core.provider, receipt["request_id"], units),
                          native["estimated_cost_usd"])


def _review(core, directory):
    # Exercise the native adapter. Refuse HTTP below route admission and
    # keep the process-wide socket audit as a second independent guard.
    reason = "review_fixture_dispatch_attempted"
    with patch("urllib.request.OpenerDirector.open", side_effect=ProofError(reason)) as transport:
        usage = _review_claim(core, directory)
        _check(transport.call_count == 0, reason)
        return usage


def _review_claim(core, directory):
    from review_sensei.errors import ReviewInputError
    from review_sensei.llm_routing import NativeTransportPolicy, TransportRequest
    from review_sensei.models import ProviderRequest
    from review_sensei.provider_usage import (
        DispatchUsage,
        ProviderUsageObservation,
        normalize_usage,
        reconcile_dispatch_usage,
        usage_receipt,
    )
    from review_sensei.providers.ollama import OllamaProvider
    from review_sensei.request_packing import pack_primary, primary_intent_digest
    from review_sensei.transport_intent import (
        AdaptedDispatch,
        DispatchGrant,
        DispatchGrantFence,
        DispatchJournal,
    )

    class Adapter:
        def __init__(self, endpoint):
            self.endpoint = endpoint

        def is_compatible(self, request):
            endpoint = self.endpoint if request.endpoint_profile == "fixture-profile" else ""
            core.resolve(
                request.provider, request.model, request.transport, endpoint, schemas=False,
                limits=dict(request.options),
            )
            return True

    native_request = ProviderRequest("Fixture review.", max_response_bytes=_BYTES, max_output_tokens=128)
    request = TransportRequest(
        core.provider, _MODEL, "api", "fixture-profile", "operator",
        options=(("max_output_tokens", native_request.max_output_tokens),), required=("complete-text",),
    )
    native_policy = NativeTransportPolicy(request, core.endpoint, frozenset({"complete-text"}))
    adapter = Adapter(core.endpoint)
    route_pin = native_policy.resolve(request, adapter=adapter)
    changed_policy = replace(native_policy, endpoint=core.endpoint + "/changed")
    _held(
        lambda: changed_policy.resolve(request, adapter=Adapter(changed_policy.endpoint)),
        ReviewInputError, "transport_route_denied", attribute="diagnostic",
    )
    task = "1" * 64
    request_id = "2" * 64
    journal = DispatchJournal.create(directory / "review.sqlite", task=task, max_calls=1,
                                     max_input_bytes=_BYTES, max_output_bytes=_BYTES)
    provider = OllamaProvider(model=_MODEL, base_url=core.endpoint)
    plan = pack_primary(provider, native_request, require_wire=True)
    wire = plan.wire
    _check(wire is not None, "review_wire_unavailable")
    packet_digest = primary_intent_digest(provider, native_request, plan)
    grant = DispatchGrant(journal.identity, task, _STAGE, request_id, 1, route_pin, packet_digest, _BYTES)

    def authorize(issued):
        return AdaptedDispatch(
            native_policy, request, issued, journal, lambda current: current is issued,
            adapter=adapter, fence=DispatchGrantFence(issued),
        )

    adapted = authorize(grant)

    def claim(selected, *, effective_request=native_request, seconds_left=5.0, context=adapted):
        context.claim(
            selected, provider=provider, native_request=effective_request,
            packet_digest=packet_digest, response_bytes=_BYTES, stage=_STAGE,
            remaining_seconds=lambda: seconds_left,
        )

    _held(lambda: claim(replace(wire, endpoint=wire.endpoint + "/changed")), ReviewInputError,
          "transport_grant_changed", attribute="diagnostic")
    changed_request = replace(native_request, max_output_tokens=64)
    _held(lambda: claim(wire, effective_request=changed_request), ReviewInputError,
          "transport_route_denied", attribute="diagnostic")
    _held(lambda: claim(wire, seconds_left=0.0), ReviewInputError,
          "deadline_exceeded", attribute="diagnostic")
    revoked = authorize(replace(grant, request="3" * 64))
    revoked.fence.revoke()
    _held(lambda: claim(wire, context=revoked), ReviewInputError,
          "transport_grant_changed", attribute="diagnostic")
    _check(journal.observe(revoked.grant) == ("unclaimed", None), "review_revoked_intent_claimed")
    _check(journal.observe(grant) == ("unclaimed", None), "review_drift_claimed_intent")
    claim(wire)
    tokens = normalize_usage(prompt=100, output=50, total=150, cached=20, reasoning=10,
                             reasoning_in_completion=True)
    observation = ProviderUsageObservation(
        1, _STAGE, "initial", "response_received", core.provider, _MODEL, tokens=tokens,
    )
    receipt = usage_receipt(observation, task=task, request=request_id, attempt=1, stage=_STAGE,
                            provider=core.provider, grant_binding=grant.binding)
    # This fixture has no live sender. Only the journal recovery API may settle it.
    _held(lambda: adapted.record(observation, output_bytes=12), ReviewInputError,
          "transport_sender_required", attribute="diagnostic")
    expected = DispatchUsage(
        task, _STAGE, request_id, 1, core.provider, "response_received",
        tokens=normalize_usage(prompt=_UNITS["input"], output=_UNITS["output"], total=150,
                               cached=_UNITS["cached_input"], reasoning=_UNITS["reasoning"],
                               reasoning_in_completion=_UNITS["reasoning_in_output"]),
        token_basis="measured", grant_binding=grant.binding,
    )
    response_size = len(b"fixture text")

    def verify_fixture(current, recovered, size):
        return current == grant and recovered == expected and size == response_size

    recovery = DispatchJournal(journal.path)
    _held(lambda: recovery.reconcile(grant, receipt, output_bytes=response_size + 1,
                                     verify_native_receipt=verify_fixture), ReviewInputError,
          "transport_receipt_unverified", attribute="diagnostic")
    _check(recovery.observe(grant) == ("pending", None), "review_unverified_receipt_applied")
    recovery.reconcile(grant, receipt, output_bytes=response_size, verify_native_receipt=verify_fixture)
    _check(
        receipt.identity == ("review", grant.binding)
        and journal.observe(grant) == ("response_received", receipt.to_json())
        and reconcile_dispatch_usage([receipt, receipt]) == (receipt,),
        "review_receipt_reconciliation_mismatch",
    )
    units = {
        "input": tokens.prompt_tokens, "cached_input": tokens.cached_prompt_tokens,
        "output": tokens.completion_tokens, "reasoning": tokens.reasoning_tokens,
        "cached_in_input": True, "reasoning_in_output": tokens.reasoning_in_completion,
    }
    return _compare_usage(_receipt("review", core.provider, receipt.request, units))


def _qa(core, directory):
    from qasensei_v2.common import QAError, normalized_sha
    from qasensei_v2.planner.route_boundary import route_boundary, validate_selected_route
    from qasensei_v2.planner.routing import PLANNER_CONFIG_SCHEMA, resolve_stage_route
    from qasensei_v2.planner.usage_receipts import reconcile_usage, usage_record

    class NoCredentials(dict):
        def get(self, key, default=None):
            _check(key != "FIXTURE_QA_KEY", "qa_credential_lookup")
            return super().get(key, default)

    grant = "c" * 64

    def approve(request):
        core.resolve(
            request["provider"], request["model"], request["transport"], request["endpoint_profile"],
            schemas="structured_json" in request["required_capabilities"],
        )
        return {
            "schema": "sensei.qa.route-compatibility/1", "status": "verified",
            "request_sha256": normalized_sha(request), "grant_sha256": grant,
        }

    def route(endpoint):
        return resolve_stage_route(
            {"schema": PLANNER_CONFIG_SCHEMA, "default_route": {
                "provider": core.provider, "model": _MODEL, "base_url": endpoint,
                "credential_env": "FIXTURE_QA_KEY",
            }},
            "acceptance", env=NoCredentials(), require_credentials=False,
        )

    with route_boundary(approve, grant_sha256=grant):
        admitted = route(core.endpoint)
        _check(validate_selected_route(admitted) == admitted["_compatibility_sha256"], "qa_route_pin_missing")
        _held(lambda: route("http://127.0.0.1:18123"), QAError, "route_boundary_hold")
    receipt = usage_record(
        subject={"reference": "fixture"}, operation="fixture-operation", stage="acceptance",
        attempt="fixture-attempt", request="fixture-request", route=admitted, outcome="acknowledged",
        usage={**_COUNTS, "cached_in_input": True, "reasoning_in_output": True},
    )
    native = reconcile_usage([receipt, receipt], rates={
        (core.provider, receipt["model"]): {"version": _RATE_VERSION, **_RATES},
    })
    _check(
        native["confirmed"] == 1 and receipt["model"] == normalized_sha(_MODEL)
        and native["estimated_cost_usd"] is not None,
        "qa_native_replay_changed",
    )
    return _compare_usage(_receipt("qa", core.provider, receipt["request"], receipt["units"]),
                          native["estimated_cost_usd"])


def main():
    effects = 0

    def offline(event, arguments):
        nonlocal effects
        if event.startswith("socket.") or event in {"subprocess.Popen", "os.system", "os.posix_spawn", "os.exec"}:
            effects += 1
            raise ProofError("external_effect_refused")

    sys.addaudithook(offline)
    results = {}
    for product, check in (("code", _code), ("manager", _manager), ("qa", _qa), ("review", _review)):
        try:
            core = CoreCompatibility(product)
            with TemporaryDirectory(prefix="sensei-route-proof-") as scratch:
                usage = check(core, Path(scratch).resolve())
            _check(core.approvals > 0, "core_compatibility_unobserved")
            _check(core.refusals > 0, "core_drift_refusal_unobserved")
            results[product] = {
                "status": "passed", "allowed": "admitted", "changed": "held",
                "core_drift_checked": core.refusals > 0, "synthetic_usage": usage,
            }
        except ImportError:
            results[product] = {"status": "unavailable", "reason": "product_or_core_import_failed"}
        except ProofError as error:
            results[product] = {"status": "failed", "reason": str(error)}
        except Exception:  # noqa: BLE001
            results[product] = {"status": "failed", "reason": "product_route_or_usage_check_failed"}
    passed = effects == 0 and all(row["status"] == "passed" for row in results.values())
    print(json.dumps({
        "version": 1, "status": "passed" if passed else "failed", "products": results,
        "evidence": "offline_route_admission_and_synthetic_receipts",
        "external_effect_attempts": effects,
    }, sort_keys=True, separators=(",", ":")))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
