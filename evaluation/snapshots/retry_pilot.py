"""Execute a three-product offline pilot against the same pinned source and service-only edit."""

import ast
import json
import os
import subprocess
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from code_sensei.architecture_retry import (
    is_retry_assessment_passing,
    select_retry_repair,
    validate_retry_policy,
)
from manager_sensei.core import sha
from manager_sensei.planner_impact import REQUEST_SCHEMA, plan_impact
from review_sensei.architecture_audit.checks import Route
from review_sensei.architecture_audit.contract import digest, validate_request
from review_sensei.architecture_audit.impact import audit_impact, native_impact
from review_sensei.architecture_audit.incremental import run
from review_sensei.architecture_audit.inventory import inventory

from sensei_core.artifacts import create_snapshot, verify_snapshot
from sensei_core.artifacts.wire import canonical

LAYERS = (
    ("gateway", "gate", "gate/entry.py", "start"),
    ("service", "work", "work/request.py", "send"),
    ("client", "leaf", "leaf/remote.py", "submit"),
)
POLICY = "CLIENT-ONLY"
DOC = "docs/retry.md"
TEXT = "Only the client may retry. Allow three attempts total for one request.\n"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def git(root, *args):
    env = {
        "PATH": os.environ["PATH"],
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_NO_LAZY_FETCH": "1",
    }
    for role in ("AUTHOR", "COMMITTER"):
        env["GIT_" + role + "_NAME"] = "Fixture"
        env["GIT_" + role + "_EMAIL"] = "fixture@example.invalid"
        env["GIT_" + role + "_DATE"] = "1700000000 +0000"
    return subprocess.run(
        ["git", "-C", root, "-c", "core.hooksPath=" + os.devnull, *args],
        check=True,
        env=env,
        capture_output=True,
        timeout=15,
        text=True,
    ).stdout.strip()


def write(root, rel, body):
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(body, encoding="utf-8")


def source(index, attempts):
    name = LAYERS[index][3]
    if index < 2:
        module = LAYERS[index + 1][2][:-3].replace("/", ".")
        child = LAYERS[index + 1][3]
        prefix = f"from {module} import {child}\n"
    else:
        child, prefix = "transport", ""
    if attempts == 1:
        return prefix + f"\ndef {name}():\n    return {child}()\n"
    body = (
        prefix
        + f"""import random
import time

def {name}():
    for ordinal in range({attempts}):
        try:
            return {child}()
        except TimeoutError:
            time.sleep(random.uniform(0.01, 0.02))
    raise TimeoutError("out of attempts")
"""
    )
    if index == 2:
        body += '\ndef transport():\n    raise TimeoutError("no response")\n'
    return body


def pins(roots):
    return [
        {
            "id": repo,
            "commit": git(root, "rev-parse", "HEAD"),
            "tree": git(root, "rev-parse", "HEAD^{tree}"),
        }
        for repo, root in sorted(roots.items())
    ]


def rule_for(roots):
    return {
        "rule_id": POLICY,
        "repo_id": "gate",
        "kind": "retry_amplification",
        "scope": ["gate/entry.py"],
        "target": "synthetic-resource",
        "peer": "work",
        "document": {
            "repo_id": "gate",
            "commit": git(roots["gate"], "rev-parse", "HEAD"),
            "path": DOC,
            "sha256": sha256(TEXT.encode()).hexdigest(),
        },
        "expected": TEXT.strip(),
        "retry_policy": {
            "id": POLICY,
            "operation": "submit",
            "dependency": "synthetic-resource",
            "max_total_attempts": 3,
            "max_retry_layers": 1,
            "retry_owner": "client",
            "require_backoff": True,
            "require_jitter": True,
            "unit": "attempts_per_request",
            "path": [
                {
                    "layer": layer,
                    "repo_id": repo,
                    "module": module,
                    "entry": entry,
                    "default_unit": "attempts",
                }
                for layer, repo, module, entry in LAYERS
            ],
        },
    }


def project(roots, vector, policy, *, omit_gateway):
    """Evaluate source locations without running application code or accepting producer advice."""
    paths = {repo: [path] for _, repo, path, _ in LAYERS}
    grant = {
        "producer": "sensei-core",
        "extractor": "python-ast.v1",
        "repositories": vector,
        "paths": paths,
        "scope_digest": sha256(canonical(paths)).hexdigest(),
        "policy_digest": policy,
    }
    facts = []
    for layer, repo, path, entry in LAYERS:
        if omit_gateway and layer == "gateway":
            continue
        module = ast.parse((roots[repo] / path).read_bytes())
        (node,) = (f for f in module.body if isinstance(f, ast.FunctionDef) and f.name == entry)
        facts.append(
            {
                "repo": repo,
                "path": path,
                "kind": "symbol",
                "subject": entry,
                "target": "",
                "origin": "observed",
                "confidence": "exact",
                "start": node.lineno,
                "end": node.end_lineno,
            }
        )
    record = create_snapshot(grant=grant, roots=roots, facts=facts)
    grant["snapshot_digest"] = record["digest"]
    raw = canonical(record)
    require(verify_snapshot(raw, grant=grant, roots=roots)["status"] == "verified", "producer")
    return raw, grant, record["facts"]


def manager(roots, before, rule, counts):
    policies = {POLICY: {"revision": sha(rule), "adr_fact": None, "retry": rule["retry_policy"]}}
    raw, grant, facts = project(roots, before, sha(policies), omit_gateway=False)
    # The host selects and attests observations. The graph cannot approve a change.
    observed = {row[1]: n for row, n in zip(LAYERS, counts, strict=True)}
    request = {
        "schema": REQUEST_SCHEMA,
        "subject": {"repo_id": "work", "repository": "example/work"},
        "stories": [
            {
                "story_id": "repair",
                "edits": [{"repo": "work", "path": "work/request.py"}],
                "interfaces": [],
                "obligations": ["client-limit"],
                "policies": [POLICY],
                "assumptions": {},
                "predecessors": [],
                "retry_repair": True,
            }
        ],
        "prior": {},
        "admitted": [],
        "policies": policies,
        "observations": {
            f["id"]: {"attempts": observed[f["repo"]], "backoff": True, "jitter": True}
            for f in facts
        },
    }
    result = plan_impact(raw, grant=grant, roots=roots, request=request)
    denied = {**grant, "paths": {**grant["paths"], "gate": []}}
    require(
        plan_impact(raw, grant=denied, roots=roots, request=request)["status"] == "hold",
        "manager did not revoke",
    )
    return result["stories"]["repair"]["retry"][POLICY]


def audit(roots, vector, rule, base):
    baseline = {
        "schema": "architecture-baseline/v1",
        "project_id": "pilot",
        "revision": "initial",
        "approved_by": "Synthetic policy owner",
        "modules": [],
        "rules": [rule],
        "exceptions": [],
        "repositories": [
            {"repo_id": repo, "default_ref": "refs/heads/main"} for repo in sorted(roots)
        ],
    }
    request = {
        "schema": "architecture-request/v1",
        "project_id": "pilot",
        "repo_id": "gate",
        "baseline": baseline,
        "baseline_digest": digest(baseline),
        "snapshot": [
            {"repo_id": p["id"], "commit": p["commit"], "tree": p["tree"]} for p in vector
        ],
        "evaluated_at": "2026-12-31T00:00:00Z",
        "mode": "incremental",
        "profile": "static-v1",
    }
    validate_request(request, request["baseline_digest"])
    current = inventory(request, roots)
    native = native_impact(request, roots, current, base["commit"], base["tree"])
    raw, grant, _ = project(roots, vector, digest(baseline), omit_gateway=True)
    effect = audit_impact(request, native, raw, grant, roots)
    require({"repo": "gate", "path": "gate/entry.py"} in effect["required"], "gateway missing")
    require(effect["native_requirements_without_observed_facts"] >= 1, "native evidence absent")
    report, _ = run(request, roots, current, Route(), None, True)
    require(report["execution"] == "completed", "native audit incomplete")
    (check,) = report["retry_assessments"]
    return check, report["findings"]


def case(root, counts, initial, residual, expected):
    roots = {}
    for i, (_, repo, path, _) in enumerate(LAYERS):
        checkout = root / repo
        checkout.mkdir(parents=True)
        roots[repo] = checkout
        git(checkout, "init", "-q", "-b", "main", "--object-format=sha1", "--template=")
        write(checkout, path, source(i, counts[i]))
        if repo == "gate":
            write(checkout, DOC, TEXT)
        git(checkout, "add", ".")
        git(checkout, "commit", "-qm", "Initial policy control")
    before = pins(roots)
    base = next(p for p in before if p["id"] == "gate")
    rule = rule_for(roots)
    planned = manager(roots, before, rule, counts)
    require(
        (planned["before"], planned["projected"], planned["status"])
        == (initial, residual, expected),
        "manager prediction",
    )
    reviewed, findings = audit(roots, before, rule, base)
    entries = {
        repo: {path: git(roots[repo], "rev-parse", "HEAD:" + path)} for _, repo, path, _ in LAYERS
    }
    validate_retry_policy(rule, roots, entries)
    require(reviewed["proven_bound"] == initial, "review baseline")
    if is_retry_assessment_passing(reviewed, rule):
        require(expected == "no_change" and not findings, "unexpected pass")
        decision = "no_change"
    else:
        selection = select_retry_repair(findings[0], rule, reviewed, entries, "work")
        require(selection["expected_bound_after_repair"] == residual, "code residual")
        require(selection["repair_scope_complete"] == (residual <= 3), "code completeness")
        require(selection["requires_separate_approval"] == (residual > 3), "code scope")
        decision = "scope_complete" if selection["repair_scope_complete"] else "separate_approval"
    if counts[1] != 1:
        # This is an independent hypothetical candidate, including on a hold.
        write(roots["work"], "work/request.py", source(1, 1))
        git(roots["work"], "add", ".")
        git(roots["work"], "commit", "-qm", "Prepared service-only control")
    after = pins(roots)
    assessment, _ = audit(roots, after, rule, base)
    require(assessment["proven_bound"] == residual, "review candidate")
    require(is_retry_assessment_passing(assessment, rule) == (residual <= 3), "code candidate")
    require(all(not git(r, "status", "--porcelain") for r in roots.values()), "unexpected write")
    return {
        "before": initial,
        "projected": planned["projected"],
        "manager": planned["status"],
        "code_scope": decision,
        "review_bound": assessment["proven_bound"],
        "review_owner": assessment["obligations"]["owner"],
        "gateway_recovered": True,
        "before_pins": sha(before),
        "candidate_pins": sha(after),
    }


def main():
    controls = [
        ((3, 3, 3), 27, 9, "residual_violation"),
        ((1, 3, 3), 9, 3, "feasible"),
        ((1, 1, 3), 3, 3, "no_change"),
    ]
    with TemporaryDirectory() as tmp:
        rows = [case(Path(tmp).resolve() / row[3], *row) for row in controls]
    print(
        json.dumps(
            {"passed": True, "scope": "static_policy_and_native_projections", "cases": rows},
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
