"""Check the product privacy adapters against the real, installed Core backend."""

import hashlib
import importlib
import json
import re
import sys
from functools import partial
from types import MappingProxyType

_CANARY = "composed-fixture-person@example.invalid"
_TEXT = "Keep the fixture summary."
_DIRTY = f"{_TEXT} Contact {_CANARY}"
_PROJECTED_CANARY = re.compile(
    re.escape(_DIRTY.removesuffix(_CANARY)) + r"\[SENSEI-[0-9a-f]{32}-[1-9][0-9]{0,3}\]"
)
_BINDING = hashlib.sha256(b"synthetic privacy approval").hexdigest()


class ContractError(Exception):
    """A fixed evidence or wiring error."""


class Evidence:
    """Forward every verifier invocation to Core without retaining packets."""

    def __init__(self, verify):
        self.verify = verify
        self.changed_seen = False
        self.changed_verified = False
        self._expected = None

    def __call__(self, packet, **options):
        self.changed_seen |= _has_projection(packet)
        expected = self._expected
        matches = expected is not None and _packet_digest(packet) == expected
        result = self.verify(packet, **options)
        _must(result is None, "privacy_verifier_invalid_result")
        # Core accepts only aliases issued by the live session. Count that
        # verdict only for the exact packet supplied at the tested boundary.
        self.changed_verified |= matches and _packet_digest(packet) == expected

    def check_projection(self, packet, check, refusal):
        _projected(packet)
        expected = self._expected = _packet_digest(packet)
        self.changed_verified = False
        try:
            status = _status(check, refusal)
            if status == "allowed":
                self.changed_verified &= _packet_digest(packet) == expected
            return status
        finally:
            self._expected = None


def _must(condition, reason):
    if not condition:
        raise ContractError(reason)


def _status(call, refusal):
    try:
        call()
    except refusal:
        return "held"
    return "allowed"


def _denials(aliases, check, refusal):
    # Capture only fixed statuses, even if a product returns an unsafe message.
    return {name: _status(partial(check, text), refusal) for name, text in aliases.items()}


def _packet_digest(packet):
    data = json.dumps(packet, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).digest()


def _has_projection(packet):
    text = json.dumps(packet)
    return _CANARY not in text and _PROJECTED_CANARY.search(text) is not None


def _projected(packet):
    _must(_has_projection(packet), "changed_canary_unclean")


def _code(module, session, verify, aliases):
    approved = True
    good = {"body": _TEXT, "retry": False}
    dirty = {"body": _DIRTY, "retry": False}
    options = {"channel": "model", "destination": "fixture"}
    refusal = module.CodeSenseiError
    with module.outbound_privacy(
        session, require_clean=verify,
        authorize=lambda channel, destination: approved and (channel, destination) == ("model", "fixture"),
    ):
        def confirm(packet):
            verified = module.verify_packet(packet, **options)
            _must(verified is not None, "privacy_scope_inactive")
            verified.confirm(packet)
            return verified

        accepted = module.project_packet(good, allow_changes=True, **options)
        _must(accepted == good, "clean_packet_changed")
        confirmed = confirm(accepted)
        raw = _status(lambda: confirm(dirty), refusal)
        projected = module.project_packet(dirty, allow_changes=True, **options)
        changed = verify.check_projection(projected, lambda: confirm(projected), refusal)

        foreign = _denials(aliases, lambda text: confirm({**good, "body": text}),
                           refusal)
        approved = False
        revoked = _status(lambda: confirmed.confirm(accepted), refusal)
    _must(not module.privacy_enabled(), "task_scope_retained")
    return raw, changed, revoked, foreign


def _manager(module, session, verify, aliases):
    approved = True
    good = {"body": _TEXT, "retry": False}
    dirty = {"body": _DIRTY, "retry": False}
    destination = "https://fixture.invalid/v1"
    with module.outbound_privacy(
        lambda: session, require_clean=verify, policy_sha256=_BINDING,
        check_access=lambda endpoint, paths: approved and endpoint == destination and not paths,
    ):
        task = module.current_privacy()
        accepted = task.project(good, destination=destination)
        _must(accepted.value == good and not accepted.changed, "clean_packet_changed")
        def check_wire(payload):
            body = json.dumps(payload).encode()
            wire = module.WireProjection(destination, _BINDING, body, ())
            with module.bind_wire(wire):
                module.check_wire(destination, _BINDING, body, describe=lambda: payload)

        check_wire(accepted.value)
        raw = _status(
            lambda: module.require_export_clean(dirty, destination=destination), module.PrivacyRefusal,
        )
        try:
            projection = task.project(dirty, destination=destination)
        except module.PrivacyRefusal:
            # Manager verifies its projection before handing it to the wire gate.
            _must(verify.changed_seen, "changed_canary_verification_unobserved")
            changed = "held"
        else:
            changed = verify.check_projection(
                projection.value, lambda: check_wire(projection.value), module.PrivacyRefusal,
            )

        foreign = _denials(
            aliases, lambda text: check_wire({**good, "body": text}),
            module.PrivacyRefusal,
        )
        approved = False
        revoked = _status(lambda: check_wire(accepted.value), module.UnsentPrivacyRefusal)
    _must(module.current_privacy() is None, "task_scope_retained")
    return raw, changed, revoked, foreign


def _review(module, session, verify, aliases):
    approved = True
    endpoint = "https://fixture.invalid/v1/chat/completions"
    params = {"provider": "fixture", "model": "fixture", "endpoint": endpoint, "embedded": ()}
    good = json.dumps({"model": "fixture", "messages": [{"role": "user", "content": _TEXT}]}).encode()
    dirty = json.dumps({"model": "fixture", "messages": [{"role": "user", "content": _DIRTY}]}).encode()
    with module.outbound_privacy_scope(
        session, require_clean=verify, destinations=(endpoint,),
        grant_is_current=lambda target: approved and target == endpoint,
    ):
        run = module.privacy_run()

        def check(body):
            run.check(module.model_packet(body=body, **params), endpoint=endpoint)

        check(good)
        raw = _status(lambda: check(dirty), module.OutboundPrivacyRefused)
        projected = module.project_model_body(
            run, body=dirty, editable=(("messages", 0, "content"),), **params,
        )
        body = json.loads(projected)
        packet = module.model_packet(body=projected, **params)
        _must(packet["body"] == body, "projected_wire_changed")
        changed = verify.check_projection(
            packet, lambda: run.check(packet, endpoint=endpoint), module.OutboundPrivacyRefused,
        )

        def check_alias(text):
            wire = {"model": "fixture", "messages": [{"role": "user", "content": text}]}
            check(json.dumps(wire).encode())

        foreign = _denials(aliases, check_alias, module.OutboundPrivacyRefused)
        approved = False
        revoked = _status(lambda: check(good), module.OutboundPrivacyRefused)
    _must(module.privacy_run() is None, "task_scope_retained")
    return raw, changed, revoked, foreign


def _qa(module, session, verify, aliases):
    approved = True
    good = {"system_prompt": _TEXT, "projected_input": {}, "qualified_skills": []}
    dirty = {**good, "system_prompt": _DIRTY}
    params = {"kind": "fixture-export", "destination": "fixture-artifact"}
    with session as active, module.outbound_privacy(
        active, verify, binding_sha256=_BINDING,
        authorize=lambda kind, destination: approved and (kind, destination) == tuple(params.values()),
    ):
        task = module.current_privacy()
        accepted = task.project(good)
        _must(accepted == good, "clean_packet_changed")

        def check(payload):
            module.screen_artifact(data=json.dumps(payload).encode(), **params)

        check(accepted)
        raw = _status(lambda: check(dirty), module.PrivacyRefusal)
        projected = task.project(dirty)
        artifact = {"surface": params["kind"], "destination": params["destination"], "payload": projected}
        changed = verify.check_projection(
            artifact, lambda: check(projected), module.PrivacyRefusal,
        )

        foreign = _denials(aliases, lambda text: check({**good, "system_prompt": text}),
                           module.PrivacyRefusal)
        approved = False
        revoked = _status(lambda: check(accepted), module.PrivacyRefusal)
    _must(module.current_privacy() is None, "task_scope_retained")
    return raw, changed, revoked, foreign


# Keep the required wiring immutable so the active registry can be checked
# before a partial probe could report success.
_REQUIRED_PRODUCTS = MappingProxyType({
    "code": ("code_sensei.outbound_privacy", _code),
    "manager": ("manager_sensei.outbound_privacy", _manager),
    "qa": ("qasensei_v2.outbound_privacy", _qa),
    "review": ("review_sensei.outbound_privacy", _review),
})
_PRODUCTS = _REQUIRED_PRODUCTS


def _evaluate(name, check, privacy, aliases):
    try:
        module = importlib.import_module(name)
    except Exception:  # noqa: BLE001
        return {"status": "unavailable", "reason": "product_import_failed"}
    try:
        session = privacy.PrivacySession()
        verifier = Evidence(session.require_clean)
        raw, changed, revoked, foreign = check(module, session, verifier, aliases)
        _must(changed in ("allowed", "held"), "invalid_projection_status")
        _must(changed == "held" or verifier.changed_verified, "projected_alias_unverified")
        _must(raw == revoked == "held", "boundary_allowed_unsafe_input")
        _must(set(foreign.values()) == {"held"}, "boundary_allowed_unissued_alias")
        return {
            "status": "passed" if changed == "allowed" else "projection_held",
            "clean": "allowed",
            "unprojected_canary": raw,
            "canary_removed_before_verification": True,
            "projected_canary": changed,
            "revoked": revoked,
            **foreign,
        }
    except ContractError as error:
        return {"status": "failed", "reason": str(error)}
    except Exception:  # noqa: BLE001
        return {"status": "failed", "reason": "product_check_failed"}


def _offline(event, arguments):
    if event.startswith("socket.") or event in {"subprocess.Popen", "os.system", "os.posix_spawn"}:
        raise ContractError("offline_effect_refused")


def main():
    sys.addaudithook(_offline)
    importlib.invalidate_caches()
    report = {"version": 1, "products": {}}
    products = _PRODUCTS
    try:
        _must(products == _REQUIRED_PRODUCTS, "invalid_product_registrations")
        privacy = importlib.import_module("sensei_core.privacy")
        if not callable(privacy.require_clean) or not callable(
            getattr(privacy.PrivacySession, "require_clean", None)
        ):
            raise ContractError("core_backend_unavailable")
        with privacy.PrivacySession() as previous:
            prior = previous.sanitize(_DIRTY)
        _projected(prior)
        _must(
            _status(lambda: privacy.require_clean(prior), privacy.PrivacyError) == "held",
            "unbound_verifier_allowed_alias",
        )
        aliases = {
            "prior_session_alias": prior,
            "forged_alias": _TEXT + " [SENSEI-" + "0" * 32 + "-1]",
            "generic_mask": _TEXT + " [SENSEI-MASK]",
        }
        report["unbound_verifier"] = "held"
    except (ImportError, AttributeError):
        report["status"] = "unavailable"
        report["reason"] = "core_backend_unavailable"
    except ContractError as error:
        report["status"] = "failed"
        report["reason"] = str(error)
    except Exception:  # noqa: BLE001
        report["status"] = "failed"
        report["reason"] = "core_check_failed"
    else:
        for product, (name, check) in products.items():
            report["products"][product] = _evaluate(name, check, privacy, aliases)
        statuses = {row["status"] for row in report["products"].values()}
        if statuses == {"passed"}:
            report["status"] = "passed"
        elif statuses <= {"passed", "projection_held"}:
            report["status"] = "projection_held"
        else:
            report["status"] = "failed"
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
