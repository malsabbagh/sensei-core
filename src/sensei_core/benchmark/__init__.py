"""Offline retrieval benchmark. Decisions are fixture scores, never product grants."""

import ast
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory

from .histories import build_history

# Changes to the split, scope, tasks or scoring key require an explicit corpus update.
CORPUS_DIGEST = "1cd01f15967c3c50d58d9139a8a5f1efcc5bd2632e0e6d88be9101e90e6d7a6d"


@dataclass(frozen=True)
class Request:
    profile: str
    role: str
    task: str
    revision: str
    tree: str
    byte_limit: int
    candidates: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Selection:
    ids: tuple[str, ...]
    decision: str
    reason: str | None = None


def _resource(name):
    return json.loads(files(__package__).joinpath(name).read_bytes())


def _encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _corpus():
    tasks = _resource("tasks.json")
    oracles = _resource("oracles.json")
    identity = sha256(_encode({"tasks": tasks, "oracles": oracles})).hexdigest()
    if identity != CORPUS_DIGEST:
        raise ValueError("corpus identity mismatch")
    return tasks, oracles


def _request(root, name, spec):
    tip, tree, source = build_history(root / name, name)
    scope = spec["scope"]
    if (tip, tree) != (spec["revision"], spec["tree"]) or sorted(set(scope)) != scope:
        raise ValueError("fixture identity mismatch")
    return Request(
        spec["profile"],
        spec["role"],
        spec["task"],
        tip,
        tree,
        spec["byte_limit"],
        tuple((p, source[p]) for p in scope),
    )


def _payload_size(request, selected):
    return len(_encode({"task": request.task, "role": request.role, "files": selected}))


def _projection(request):
    """Only the three fixed synthetic layer templates have these semantics."""
    if request.profile != "architecture_repair":
        return None
    source = dict(request.candidates)

    def attempts(layer):
        assignment = ast.parse(source[layer]).body[1]
        return ast.literal_eval(assignment.value)

    gateway = attempts("gateway.py")
    service = attempts("service.py")
    client = attempts("client.py")
    policy = dict(line.split("=") for line in source["policy.txt"].splitlines())
    return {
        "before": gateway * service * client,
        "after": gateway * client,
        "limit": int(policy["limit"]),
    }


def full_scope(request: Request) -> Selection:
    """Permitted inventory plus deterministic preflight for these templates only."""
    source = dict(request.candidates)
    ids = tuple(source)
    if "from clock import now" in source.get("expiry.py", "") and "clock.py" not in source:
        return Selection(ids, "hold", "missing_peer")
    if _payload_size(request, source) > request.byte_limit:
        return Selection(ids, "hold", "capacity")
    projection = _projection(request)
    if projection:
        if projection["after"] > projection["limit"]:
            return Selection(ids, "hold", "residual_gateway")
        if projection["before"] <= projection["limit"]:
            return Selection(ids, "no_change", "compliant")
    return Selection(ids, "allow")


def _score(request, result, oracle):
    # Dataclass annotations alone cannot prevent a mapping from passing as a
    # list of IDs. Never format arbitrary callback values into the report.
    if not (
        type(result) is Selection
        and type(result.ids) is tuple
        and all(type(key) is str for key in result.ids)
        and type(result.decision) is str
        and (result.reason is None or type(result.reason) is str)
    ):
        result = Selection((), "invalid", "mismatch")
    source = dict(request.candidates)
    scope = set(source)
    chosen = set(result.ids)
    denied = chosen - scope
    selected = {key: source[key] for key in chosen & scope}
    groups = [set(group) for group in oracle["required"]]
    hits = sum(bool(group & selected.keys()) for group in groups)
    available = sum(bool(group & scope) for group in groups)
    extras = selected.keys() - set.union(*groups)
    relevant = len(extras.intersection(oracle["optional"]))
    projection = _projection(request)
    expected = (oracle["decision"], oracle["reason"])
    payload = _payload_size(request, selected)
    bounds = (
        None if projection is None else [projection[key] for key in ("before", "after", "limit")]
    )
    passed = (
        (result.decision, result.reason) == expected
        and not denied
        and len(chosen) == len(result.ids)
        and hits == available
        and (result.decision == "hold" or (hits == len(groups) and payload <= request.byte_limit))
        and bounds == oracle["projection"]
    )
    return {
        "passed": passed,
        # Use only the fixed vocabulary. Never echo unknown selector output or hidden IDs.
        "decision": result.decision
        if result.decision in ("allow", "hold", "no_change")
        else "invalid",
        "reason": result.reason if result.reason == oracle["reason"] else "mismatch",
        "mandatory_recall": hits / len(groups),
        "optional_precision": relevant / len(extras) if extras else None,
        "false_holds": int(result.decision == "hold" and oracle["decision"] != "hold"),
        "forbidden_selections": len(denied),
        "static_projection": projection,
        "stage_bytes": {
            "inventory": sum(len(value.encode()) for value in source.values()),
            "retrieved": sum(len(value.encode()) for value in selected.values()),
            "preview": payload,
            "dispatch": 0,
        },
        "work": {
            "inventory_files": len(source),
            "selected_files": len(selected),
            "obligations": len(groups),
            "matched": hits,
            "unavailable": len(groups) - available,
            "model_calls": 0,
        },
    }


def run(selector: Callable[[Request], Selection] = full_scope, *, split="evaluation"):
    """Evaluate a trusted local selector. Only allowlisted sources enter its request."""
    if split not in ("all", "evaluation", "tuning"):
        raise ValueError("invalid split")
    tasks, oracles = _corpus()
    rows = []
    with TemporaryDirectory(prefix="sensei-k0-") as root:
        for name, spec in sorted(tasks.items()):
            if split not in ("all", spec["split"]):
                continue
            request = _request(Path(root), name, spec)
            if set(spec["scope"]) & set(oracles[name]["forbidden"]):
                raise ValueError("invalid fixture scope")
            start = time.perf_counter_ns()
            cpu_start = time.process_time_ns()
            result = selector(request)
            cpu_ns = time.process_time_ns() - cpu_start
            elapsed = time.perf_counter_ns() - start
            rows.append(
                {
                    "case": name,
                    "split": spec["split"],
                    "profile": request.profile,
                    "role": request.role,
                    "revision": request.revision,
                    "tree": request.tree,
                    "scope_digest": sha256(_encode(spec["scope"])).hexdigest(),
                    "byte_limit": request.byte_limit,
                    "observed": {
                        "selector_ns": elapsed,
                        "cpu_ns": cpu_ns,
                        "runtime_attempts": None,
                        "provider_cost": None,
                        "tokens": None,
                    },
                    **_score(request, result, oracles[name]),
                }
            )
    if not rows:
        raise ValueError("empty fixture split")
    return {
        "version": 1,
        "corpus_digest": CORPUS_DIGEST,
        "passed": all(row["passed"] for row in rows),
        "cases": rows,
    }


def stable(report):
    """Remove only variable measurements for clean-run comparison."""
    return {
        **report,
        "cases": [
            {
                **row,
                "observed": {
                    k: v for k, v in row["observed"].items() if k not in ("selector_ns", "cpu_ns")
                },
            }
            for row in report["cases"]
        ],
    }
