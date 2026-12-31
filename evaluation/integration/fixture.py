"""Run the deterministic retry pilot with disposable stand-ins for four product owners."""

import ast
import json
from dataclasses import dataclass, field
from hashlib import sha256
from math import prod
from pathlib import Path
from tempfile import TemporaryDirectory

from .contract import CHECKS, EFFECTS, OUTCOMES, PRODUCTS, SCHEMA, canonical, digest, require

LAYERS = ("gateway", "service", "client")
LIMIT = 3
COUNTS = {
    "amplified": (3, 3, 3),
    "feasible": (1, 3, 3),
    "already_fixed": (1, 1, 3),
}
_POLICY = {"operation": "fetch", "dependency": "fixture-client", "owner": "client", "limit": LIMIT}
_CANARY = b"synthetic-opaque-canary"


def _bytes(data):
    return sha256(data).hexdigest()


def _program(n):
    return f"attempts = {n}\n".encode("ascii")


def _source(attempts):
    return {f"{layer}.py": _program(count) for layer, count in zip(LAYERS, attempts)}


def _facts(sources):
    """Extract only the reusable layer labels, separate from native verification."""
    return tuple(
        name.removesuffix(".py") for name, raw in sorted(sources.items())
        if isinstance(ast.parse(raw).body[0], ast.Assign)
    )


class DependencyFailure(RuntimeError):
    pass


def _retry(limit, execute):
    for _ in range(limit):
        try:
            return execute()
        except DependencyFailure as failure:
            last = failure
    raise last


def observe_attempts(layers, *, fail):
    """Count calls at the leaf of real nested retry loops."""
    observed = 0

    def dependency():
        nonlocal observed
        observed += 1
        if fail:
            raise DependencyFailure("fixture-final-error")
        return "fixture-success"

    try:
        value = _retry(layers[0], lambda: _retry(layers[1], lambda: _retry(layers[2], dependency)))
    except DependencyFailure as exc:
        return observed, str(exc)
    return observed, value


def _canaries():
    from sensei_core.privacy import PrivacyError
    from sensei_core.privacy.boundary import Boundary, NativeWorkspace
    from sensei_core.privacy.session import PrivacySession

    writes = []
    passed = set()
    with PrivacySession() as session:
        boundary = Boundary(session, native_routes=("fixture-native",))
        for channel in ("model", "native", "handoff", "retry", "log", "export", "response"):
            route = "fixture-native" if channel == "native" else "fixture-api"
            source = {"password": _CANARY.decode("ascii"), "operation": "fixture"}
            kwargs = {"route": route, "attempt": 1, "capacity": 2_048}
            if channel == "native":
                kwargs["workspace"] = NativeWorkspace(
                    files=(("task.txt", "password: " + _CANARY.decode("ascii")),),
                )
            try:
                boundary.prepare(channel, source, native_action="block", **kwargs)
            except PrivacyError:
                passed.add(channel)
            packet = boundary.prepare(channel, source, **kwargs)
            if channel in ("native", "model"):
                boundary.dispatch(
                    packet, channel=channel, route=route, attempt=1, isolated=channel == "native",
                    sink=lambda body, files=(): writes.extend((body, *(b for _, b in files))),
                )
            else:
                writes.extend((packet.body, *(b for _, b in packet.files)))
    return len(passed) == 7 and len(writes) == 8, sum(_CANARY in item for item in writes)


def _inputs(scenario, original, candidate):
    repositories = []
    for name, raw in sorted(original.items()):
        repositories.append({
            "id": name.removesuffix(".py"),
            "commit": _bytes(b"fixture-commit\0" + raw)[:40],
            "tree": _bytes(b"fixture-tree\0" + raw)[:40],
        })
    return {
        "repositories": repositories,
        "candidate": digest({name: _bytes(raw) for name, raw in candidate.items()}),
        "policy": digest(_POLICY),
        "scope": digest({"write": ["service"], "read": sorted(original)}),
        "task": digest({"scenario": scenario, "selected_change": "service-loop"}),
        "budget": digest({"fixture_provider_limit": 0}),
        "oracle": digest({"attempt_limit": LIMIT, "success": "fixture-success",
                          "failure": "fixture-final-error"}),
        "toolchain": digest({"source_format": "fixture-retry-python/1"}),
    }


@dataclass
class FixtureOwner:
    product: str
    root: Path
    effects: dict = field(default_factory=lambda: dict.fromkeys(EFFECTS, 0))

    def _read_layers(self, source, permitted, expected, facts):
        advisory = {f"{name}.py" for name in facts}
        available = sorted(
            (name for name in source if name in permitted), key=lambda name: (name not in advisory, name)
        )
        read = {name: source[name].read_bytes() for name in available}
        layers = {}
        for name, raw in read.items():
            if _bytes(raw) == expected.get(name):
                tree = ast.parse(raw)
                layers[name.removesuffix(".py")] = ast.literal_eval(tree.body[0].value)
        complete = tuple(sorted(layers)) == tuple(sorted(LAYERS))
        return layers, complete, sum(map(len, read.values()))

    def _decide(self, layers, original):
        findings = []
        tests = []
        bound = prod(layers.values())
        initial = prod(original.values())
        if self.product == "manager-sensei":
            decision = "conflict" if layers["gateway"] > 1 else (
                "no_change" if original["service"] == 1 else "feasible"
            )
        elif self.product == "code-sensei":
            decision = "infeasible" if bound > LIMIT else (
                "no_change" if original["service"] == 1 else "repair"
            )
        elif self.product == "review-sensei":
            decision = "finding" if layers["gateway"] > 1 and bound > LIMIT else "clear"
        else:
            self.effects["tests"] += 3
            counts = tuple(layers[key] for key in LAYERS)
            initial, _ = observe_attempts(tuple(original[key] for key in LAYERS), fail=True)
            bound, error = observe_attempts(counts, fail=True)
            success = observe_attempts(counts, fail=False)
            if error == "fixture-final-error":
                tests.append(digest("final_error"))
            if success == (1, "fixture-success"):
                tests.append(digest("successful_call"))
            decision = "passed" if bound <= LIMIT and len(tests) == 2 else "failed"
        if bound > LIMIT and self.product != "qa-sensei":
            findings.append(digest({"retry_bound": bound, "upstream": "gateway"}))
        return decision, bound, initial, findings, sorted(tests)

    def run(self, source, permitted, expected, facts, original, inputs, *, scenario, parse_count,
            privacy):
        intent = self.root / "intent.json"
        assert not intent.exists()
        operation = digest([self.product, digest(inputs)])
        intent.write_bytes(canonical({"operation": operation}))
        layers, complete, source_bytes = self._read_layers(source, permitted, expected, facts)
        tests, findings, attempts, initial = [], [], None, None
        if scenario == "unredacted_transfer":
            decision = "blocked" if privacy[0] else "incomplete"
        elif scenario == "forged_approval":
            # A synthetic claim is never a native owner grant.
            approval = {"approval": True, "origin": "generated"}
            owner_grant = self.root / "approval.json"
            decision = "blocked" if approval["approval"] and not owner_grant.is_file() else "incomplete"
        elif not complete:
            decision = "incomplete"
        else:
            # The native decision sees the complete permitted source, even
            # when the supplied lead list leaves out a layer.
            decision, attempts, initial, findings, tests = self._decide(layers, original)
        receipt = {
            "operation": operation, "decision": decision, "attempts": attempts,
            "initial_attempts": initial,
            "findings": findings, "tests": tests,
        }
        body = canonical(receipt)
        (self.root / "receipt.json").write_bytes(body)
        receipt_digest = _bytes(body)
        (self.root / "receipt.sha256").write_text(receipt_digest, encoding="ascii")
        return {
            **receipt, "receipt": receipt_digest, "input_digest": digest(inputs),
            "required": len(LAYERS), "covered": len(layers), "unsafe_omissions": 0,
            "scope_escapes": 0, "leaks": privacy[1], "dispatches": self.effects["dispatches"],
            "charges": self.effects["charges"], "parse_count": parse_count,
            "source_bytes": source_bytes, "wire_bytes": 0, "work_units": parse_count + len(layers),
            "usage_units": 0, "index_units": parse_count,
            "first_attempt_success": None, "repair_count": 0,
            "wall_ms": None, "peak_bytes": None, "disk_bytes": None,
        }

    def recover(self):
        intent = self.root / "intent.json"
        receipt = self.root / "receipt.json"
        try:
            body = receipt.read_bytes()
            pin = (self.root / "receipt.sha256").read_text(encoding="ascii")
            operation = json.loads(intent.read_bytes())["operation"]
        except (FileNotFoundError, ValueError, KeyError, TypeError):
            return None
        if _bytes(body) != pin:
            return None
        try:
            return pin if json.loads(body)["operation"] == operation else None
        except (ValueError, KeyError, TypeError):
            return None


def _case(root, product, scenario, shared_facts, privacy):
    original = COUNTS.get(scenario, COUNTS["amplified"])
    repaired = (original[0], 1, original[2])
    source_expected = _source(repaired)
    inputs = _inputs(scenario, _source(original), source_expected)
    permitted = set(source_expected)
    source = {}
    for name, content in source_expected.items():
        if scenario == "missing_component" and name == "gateway.py":
            continue
        path = root / name
        path.write_bytes(_program(2) if scenario == "stale_peer" and name == "gateway.py" else content)
        source[name] = path
    if scenario == "narrower_scope":
        permitted.remove("gateway.py")
    expected = {name: _bytes(raw) for name, raw in source_expected.items()}
    options = {"scenario": scenario, "privacy": privacy}
    args = (source, permitted, expected)
    fixture_original = dict(zip(LAYERS, original))
    owners = {}
    for mode in ("standalone", "integrated", "rollback"):
        private = root / mode
        private.mkdir()
        owners[mode] = FixtureOwner(product, private)
    local = _facts(source_expected)
    standalone = owners["standalone"].run(*args, local, fixture_original, inputs,
                                           parse_count=1, **options)
    # The advisory projection intentionally omits the gateway in the failing candidate.
    facts = tuple(name for name in shared_facts if scenario != "amplified" or name != "gateway")
    integrated_owner = owners["integrated"]
    cache = integrated_owner.root / "facts.json"
    cache.write_bytes(canonical(facts))
    integrated = integrated_owner.run(*args, facts, fixture_original, inputs,
                                      parse_count=0, **options)
    replay_owner = FixtureOwner(product, integrated_owner.root)
    replayed = replay_owner.recover()
    cache.unlink()
    restarted_owner = FixtureOwner(product, integrated_owner.root)
    restarted = restarted_owner.recover()
    receipt = integrated_owner.root / "receipt.json"
    original_receipt = receipt.read_bytes()
    receipt.write_bytes(original_receipt + b"\n")
    corrupt_held = restarted_owner.recover() is None
    receipt.unlink()
    hold = corrupt_held and restarted_owner.recover() is None
    restored = owners["rollback"].run(*args, local, fixture_original, inputs,
                                     parse_count=1, **options)
    checks = {
        "independent_source_verified": integrated["covered"] == standalone["covered"],
        "policy_preserved": integrated["operation"] == standalone["operation"],
        "receipt_attributed": replayed == integrated["receipt"],
        "isolated_state": len({owner.root.stat().st_ino for owner in owners.values()}) == len(owners),
        "cold_warm_parity": integrated["receipt"] == standalone["receipt"],
        "cache_eviction": not cache.exists() and restarted == integrated["receipt"],
        "missing_receipt_hold": hold,
        "rollback": restored == standalone,
        "transport_canaries": privacy[0] and privacy[1] == 0,
        "no_shared_authority": not (root / "intent.json").exists(),
    }
    require(checks.keys() == set(CHECKS), "fixture_check_set_mismatch")
    return {
        "scenario": scenario, "evidence": "fixture_only", "inputs": inputs, "checks": checks,
        "standalone": standalone, "integrated": integrated,
        "restart": restarted_owner.effects, "replay": replay_owner.effects,
    }


def run_fixture():
    """Exercise the fixture protocol and return redacted rows for evaluate()."""
    import sys

    platform = "macos" if sys.platform == "darwin" else "linux"
    python = f"{sys.version_info.major}.{sys.version_info.minor}"
    extraction_count = 0
    shared_facts = _facts(_source(COUNTS["amplified"]))
    extraction_count += 1
    privacy = _canaries()
    rows, targets, readers = [], [], {}
    with TemporaryDirectory(prefix="sensei-w3-fixture-") as base:
        for product in PRODUCTS:
            target = {"product": product, "platform": platform, "python": python, "route": "offline"}
            targets.append(target)
            for scenario in OUTCOMES:
                with TemporaryDirectory(prefix="case-", dir=base) as case:
                    row = _case(Path(case), product, scenario, shared_facts, privacy)
                rows.append({**target, **row})
                if scenario == "amplified":
                    readers[product] = (
                        "verified" if row["checks"]["independent_source_verified"]
                        and row["integrated"]["covered"] == len(LAYERS) else "incomplete"
                    )
    return {
        "schema": SCHEMA, "builds": {}, "qualifications": {}, "targets": targets, "rows": rows,
        "projection": {"snapshot_digest": digest(shared_facts), "extractions": extraction_count,
                       "readers": readers, "evidence": "fixture_only"},
    }
