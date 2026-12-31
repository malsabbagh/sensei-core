"""Verify independent native decisions on the exact QA wheel sources."""

import json
from hashlib import sha256
from pathlib import Path

POLICY_PATH = "retry-policy.md"
POLICY_TEXT = "Only the client may retry. At most three attempts per request. Require backoff and jitter.\n"
_RULE = "CLIENT-ONLY"


class QualificationError(ValueError):
    """A fixed failure safe for the installed report."""


def _require(condition, reason):
    if not condition:
        raise QualificationError(reason)


def _pins(subject):
    return [
        {"id": role, "commit": row["commit"], "tree": row["tree"]}
        for role, row in sorted(subject["runtime"].items())
    ]


def _readers(raw, grant, roots, baseline):
    from code_sensei.core_snapshot import verify_snapshot as code_verify
    from manager_sensei.core_snapshot import verify_snapshot as manager_verify
    from qasensei_v2.core_snapshot import verify_snapshot as qa_verify
    from review_sensei.core_snapshot import verify_snapshot as review_verify

    revoked = {**grant, "paths": {**grant["paths"], "service": []}}
    stale = {**grant, "repositories": _pins(baseline)}
    absent = {name: path for name, path in roots.items() if name != "gateway"}
    rows = {}
    for product, reader in (
        ("code-sensei", code_verify), ("manager-sensei", manager_verify),
        ("qa-sensei", qa_verify), ("review-sensei", review_verify),
    ):
        outcomes = {
            "allowed": reader(raw, grant=grant, roots=roots)["status"],
            "revoked_path": reader(raw, grant=revoked, roots=roots)["status"],
            "missing_gateway_root": reader(raw, grant=grant, roots=absent)["status"],
            "baseline_pins": reader(raw, grant=stale, roots=roots)["status"],
        }
        _require(outcomes["allowed"] == "verified", "shared_candidate_reader_unverified")
        _require(outcomes["revoked_path"] == "denied", "shared_candidate_scope_escape")
        _require(outcomes["missing_gateway_root"] in ("denied", "incomplete", "invalid", "stale"),
                 "shared_candidate_missing_root_accepted")
        _require(outcomes["baseline_pins"] == "stale", "shared_candidate_stale_pins_accepted")
        rows[product] = outcomes
    return rows


def _rule(subject, roots):
    from qasensei_v2.architecture.retry import CLIENT_RETRY_POLICY

    policy = CLIENT_RETRY_POLICY
    row = subject["runtime"]["gateway"]
    body = (Path(roots["gateway"]) / POLICY_PATH).read_bytes()
    _require(body == POLICY_TEXT.encode(), "shared_candidate_policy_changed")
    return {
        "rule_id": _RULE,
        "repo_id": "gateway",
        "kind": "retry_amplification",
        "scope": ["retry_gateway.py"],
        "target": policy["dependency"],
        "peer": "service",
        "document": {
            "repo_id": "gateway", "commit": row["commit"], "path": POLICY_PATH,
            "sha256": sha256(body).hexdigest(),
        },
        "expected": POLICY_TEXT.strip(),
        "retry_policy": {
            "id": _RULE, "operation": policy["operation"], "dependency": policy["dependency"],
            "max_total_attempts": policy["max_total_attempts"], "max_retry_layers": 1,
            "retry_owner": policy["owner"], "require_backoff": True, "require_jitter": True,
            "unit": "attempts_per_request",
            "path": [
                {"layer": role, "repo_id": role, "module": f"retry_{role}.py",
                 "entry": "invoke", "default_unit": "attempts"}
                for role in policy["layer_order"]
            ],
        },
    }


def _policy_snapshot(raw, grant, roots, policy_sha):
    from sensei_core.artifacts import create_snapshot
    from sensei_core.artifacts.wire import CLAIM, canonical

    # A product's policy revision is independently pinned. Reuse only source claims.
    bindings = {key: value for key, value in grant.items() if key != "snapshot_digest"}
    bindings["policy_digest"] = policy_sha
    facts = [{key: row[key] for key in CLAIM} for row in json.loads(raw)["facts"]]
    projected = create_snapshot(grant=bindings, roots=roots, facts=facts)
    _require(projected["repositories"] == grant["repositories"], "shared_candidate_vector_changed")
    return canonical(projected), {**bindings, "snapshot_digest": projected["digest"]}


def _manager(raw, grant, roots, rule):
    from manager_sensei.core import sha
    from manager_sensei.planner_impact import REQUEST_SCHEMA, plan_impact

    policies = {_RULE: {"revision": sha(rule), "adr_fact": None, "retry": rule["retry_policy"]}}
    body, admitted = _policy_snapshot(raw, grant, roots, sha(policies))
    request = {
        "schema": REQUEST_SCHEMA,
        "subject": {"repo_id": "service", "repository": "fixture/service"},
        "stories": [{
            "story_id": "repair", "edits": [{"repo": "service", "path": "retry_service.py"}],
            "interfaces": [], "obligations": ["client-limit"], "policies": [_RULE],
            "assumptions": {}, "predecessors": [], "retry_repair": True,
        }],
        # QA measures complete requests. Those totals give no native per-layer observation.
        "observations": {}, "admitted": [], "prior": {}, "policies": policies,
    }
    report = plan_impact(body, grant=admitted, roots=roots, request=request)
    story = report["stories"]["repair"]
    retry = story["retry"][_RULE]
    _require(
        story["status"] == "hold" and retry["status"] == "unknown"
        and retry["reason"] == "missing_retry_evidence" and retry["projected"] is None,
        "manager_shared_candidate_granted_unwitnessed_bound",
    )
    return {"decision": story["status"], "reason": retry["reason"]}


def _review(raw, grant, roots, rule, baseline):
    from review_sensei.architecture_audit.checks import Route
    from review_sensei.architecture_audit.contract import digest, validate_request
    from review_sensei.architecture_audit.impact import audit_impact, native_impact
    from review_sensei.architecture_audit.incremental import run
    from review_sensei.architecture_audit.inventory import inventory

    project = {
        "schema": "architecture-baseline/v1", "project_id": "pilot", "revision": "initial",
        "approved_by": "Synthetic policy owner", "modules": [], "rules": [rule], "exceptions": [],
        "repositories": [
            {"repo_id": repo, "default_ref": "refs/heads/main"} for repo in sorted(roots)
        ],
    }
    request = {
        "schema": "architecture-request/v1", "project_id": "pilot", "repo_id": "gateway",
        "baseline": project, "baseline_digest": digest(project),
        "snapshot": [
            {"repo_id": row["id"], "commit": row["commit"], "tree": row["tree"]}
            for row in grant["repositories"]
        ],
        "evaluated_at": "2026-12-31T00:00:00Z", "mode": "incremental", "profile": "static-v1",
    }
    validate_request(request, request["baseline_digest"])
    roots = {repo: Path(path) for repo, path in roots.items()}
    current = inventory(request, roots)
    base = baseline["runtime"]["gateway"]
    native = native_impact(request, roots, current, base["commit"], base["tree"])
    body, admitted = _policy_snapshot(raw, grant, roots, request["baseline_digest"])
    input_effect = audit_impact(request, native, body, admitted, roots)
    found = {"repo": "gateway", "path": "retry_gateway.py"} in input_effect["required"]
    _require(found and input_effect["native_requirements_without_observed_facts"] >= 1,
             "review_shared_candidate_omitted_gateway")
    report, receipt = run(request, roots, current, Route(), None, True)
    _require(
        report["execution"] == "partial" and receipt["provider_calls"] == 0
        and receipt["snapshot"] == request["snapshot"],
        "review_shared_candidate_audit_unavailable",
    )
    assessment, = report["retry_assessments"]
    _require(assessment["bound_status"] == "unknown" and assessment["proven_bound"] is None,
             "review_shared_candidate_static_behavior_changed")
    return assessment, {
        "decision": "bound_unknown", "gateway_required": found,
        "reasons": sorted(assessment["unknown_reasons"]),
    }


def _code(assessment, rule, roots, facts):
    from code_sensei.architecture_retry import validate_retry_assessment, validate_retry_policy
    from code_sensei.errors import CodeSenseiError

    # The independently pinned gateway is in the source grant even though its
    # fact was omitted. Check the declared policy before accepting any audit.
    validate_retry_policy(rule, roots)
    _require(all(fact["repo"] != "gateway" for fact in facts), "shared_candidate_gateway_not_omitted")
    try:
        validate_retry_assessment(assessment, rule, require_proven=True)
    except CodeSenseiError as error:
        _require(error.code == "architecture_retry_bound_unknown",
                 "code_shared_candidate_unexpected_refusal")
    else:
        raise QualificationError("code_shared_candidate_granted_unwitnessed_bound")
    return {"decision": "hold", "reason": "architecture_retry_bound_unknown"}


def qualify(subject, baseline, snapshot, qa_observation):
    """Use unchanged QA pins with each native reader and each host's own policy."""
    from qasensei_v2.common import normalized_sha

    raw, grant, roots = snapshot
    _require(grant["repositories"] == _pins(subject) and _pins(subject) != _pins(baseline),
             "qa_candidate_vector_mismatch")
    _require(grant["policy_digest"] == subject["policy_digest"], "qa_policy_pin_mismatch")
    _require(
        qa_observation["state"] == "failed" and qa_observation["attempts"] == 9
        and qa_observation["error_preserved"] is True and qa_observation["success_preserved"] is True
        and qa_observation["missing_knowledge_edges"] == 2,
        "qa_independent_candidate_evidence_mismatch",
    )
    readers = _readers(raw, grant, roots, baseline)
    rule = _rule(subject, roots)
    manager = _manager(raw, grant, roots, rule)
    assessment, review = _review(raw, grant, roots, rule, baseline)
    code = _code(assessment, rule, roots, json.loads(raw)["facts"])
    return {
        "candidate_pins_sha256": normalized_sha(grant["repositories"]),
        "snapshot_sha256": grant["snapshot_digest"],
        "build_receipts": {
            role: normalized_sha(row["receipt"]) for role, row in subject["runtime"].items()
        },
        "readers": readers,
        "decisions": {"code": code, "manager": manager, "review": review, "qa": qa_observation},
        "numeric_static_join": "unverified", "deployment": "hold",
    }
