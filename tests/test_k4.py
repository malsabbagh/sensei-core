"""Synthetic ranking evidence with K0's frozen callback and reference scorer."""

import json
import unittest
from dataclasses import replace
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory

from test_k1 import _create, _graph

from sensei_core.benchmark import Selection, full_scope, run
from sensei_core.benchmark.histories import build_history
from sensei_core.context import (
    Candidate,
    HistorySignal,
    RankBudget,
    RankPolicy,
    TaskSignals,
    rank_evidence,
)
from sensei_core.knowledge import DocumentLink, build_graph


def compare_k0():
    """Evaluate on all splits with the decision and packing checks kept in K0."""
    specs = json.loads(files("sensei_core.benchmark").joinpath("tasks.json").read_bytes())
    rankings, inventories = {}, {}
    with TemporaryDirectory(prefix="sensei-k4-") as temporary:
        root = Path(temporary)
        repos = {}
        for name, spec in specs.items():
            repo = root / name
            pin, tree, _ = build_history(repo, name)
            if (pin, tree) != (spec["revision"], spec["tree"]):
                raise AssertionError("fixture_identity")
            repos[pin] = (name, repo)

        def select(request):
            name, repo = repos[request.revision]
            source = dict(request.candidates)
            baseline = full_scope(request)
            inventories[name] = baseline.ids
            documents = []
            if "policy.txt" in source:
                # The synthetic host explicitly grants the versioned policy. Its
                # fixture owner and the task's named source are its applicability.
                policy = dict(line.split("=", 1) for line in source["policy.txt"].splitlines())
                applies = tuple(p for p in source if p in request.task or p == policy["owner"] + ".py")
                documents.append(DocumentLink("policy.txt", applies, "policy", True))
            graph = build_graph(repo, commit=request.revision, tree=request.tree, paths=source, documents=documents)
            candidates = tuple(
                Candidate.from_file(file, search_terms=tuple(source[file.path].split()[:128]))
                for file in graph.files
            )
            references = rank_evidence(
                role=request.role,
                task=request.task,
                candidates=candidates,
                mandatory_ids=(),
                graph=graph,
                budget=RankBudget(max_optional=max(4, len(candidates) - 1)),
                policy=RankPolicy(frozenset(c.id for c in candidates)),
                profile=request.profile,
            )
            shuffled = rank_evidence(
                role=request.role,
                task=request.task,
                candidates=reversed(candidates),
                mandatory_ids=(),
                graph=graph,
                budget=RankBudget(max_optional=max(4, len(candidates) - 1)),
                policy=RankPolicy(frozenset(c.id for c in candidates)),
                profile=request.profile,
            )
            if references != shuffled:
                raise AssertionError("unstable_candidate_order")
            ranks = tuple(item.path for item in (*references.required, *references.optional))
            rankings[name] = ranks
            return Selection(ranks, baseline.decision, baseline.reason)

        scored = run(select, split="all")
        baseline = run(split="all")

    # The answer key is accessed only after ranking and K0 scoring are complete.
    oracles = json.loads(files("sensei_core.benchmark").joinpath("oracles.json").read_bytes())
    prior = {row["case"]: row for row in baseline["cases"]}
    comparison = {}
    for row in scored["cases"]:
        name = row["case"]
        relevant = set(oracles[name]["optional"]).union(*oracles[name]["required"])
        before, after = inventories[name], rankings[name]
        comparison[name] = {
            "profile": row["profile"],
            "passed": row["passed"],
            "recall": (prior[name]["mandatory_recall"], row["mandatory_recall"]),
            "distractors": (len(set(before) - relevant), len(set(after) - relevant)),
            "ordered": after,
            "rank_changes": {path: (before.index(path) + 1, rank) for rank, path in enumerate(after, 1)},
            "model_calls": row["work"]["model_calls"],
        }
    return comparison


class RankingTests(unittest.TestCase):
    def test_k0_six_profiles_and_retry_chain(self):
        comparisons = compare_k0()
        expected_recall = {
            "cache": (1.0, 1.0),
            "capacity": (1.0, 1.0),
            "expiry": (1.0, 1.0),
            "feed": (1.0, 1.0),
            "imports": (1.0, 1.0),
            "missing": (0.5, 0.5),
            "north": (1.0, 1.0),
            "rounding": (1.0, 1.0),
            "south": (1.0, 1.0),
            "west": (1.0, 1.0),
        }
        self.assertEqual(comparisons.keys(), expected_recall.keys())
        self.assertEqual({item["profile"] for item in comparisons.values()}, {
            "bug", "feature", "refactor", "architecture_repair", "performance", "regression",
        })
        self.assertTrue(all(item["passed"] for item in comparisons.values()), comparisons)
        for case, result in comparisons.items():
            with self.subTest(case=case):
                self.assertEqual(result["recall"], expected_recall[case])
                self.assertLessEqual(result["distractors"][1], result["distractors"][0])
                self.assertEqual(result["model_calls"], 0)
        for case in ("north", "south", "west"):
            row = comparisons[case]
            self.assertTrue(set(row["ordered"][:5]) >= {
                "service.py", "gateway.py", "client.py", "policy.txt", "tests/test_fetch.py",
            }, row)
            self.assertEqual(row["distractors"], (1, 0))

    def test_rank_budget_rejects_missing_or_unbounded_fields(self):
        inputs = {"entry.py": b"def run(): return 1\n"}
        with TemporaryDirectory(prefix="sensei-k4-") as name:
            root = Path(name) / "repo"
            graph = _graph(root, _create(root, inputs), inputs)
        item, = tuple(Candidate.from_file(file) for file in graph.files)
        args = {
            "role": "implementation", "task": "Change entry.py", "graph": graph,
            "candidates": (item,), "policy": RankPolicy(frozenset({item.id})), "mandatory_ids": (),
        }
        self.assertEqual(rank_evidence(budget=RankBudget(), **args).ordered_ids, (item.id,))

        unbounded = RankBudget()
        vars(unbounded)["future_limit"] = 1
        missing = RankBudget()
        del vars(missing)["max_visits"]
        for invalid in (unbounded, missing):
            with (
                self.subTest(fields=sorted(vars(invalid))),
                self.assertRaisesRegex(ValueError, "^invalid_rank_budget$"),
            ):
                rank_evidence(budget=invalid, **args)

    def test_scope_provenance_required_and_dynamic_gaps(self):
        inputs = {
            "api.py": b"from peer import emit\ndef run(): return emit()\n",
            "peer.py": b"from api import run\ndef emit(): return run()\n",
            "private.py": b"from api import run\ndef hidden_exact_match(): return run()\n",
            "other.py": b"def run(): return 42\n",
            "required.md": b"Synthetic unrelated text.\n",
            "unavailable.py": b"def call(:\n",
        }
        with TemporaryDirectory(prefix="sensei-k4-") as name:
            root = Path(name) / "repo"
            pin = _create(root, inputs)
            graph = _graph(root, pin, inputs)
        by_path = {file.path: Candidate.from_file(file) for file in graph.files}
        forbidden = replace(by_path["private.py"], search_terms=("api.py", "hidden_exact_match", "run"))
        base = [c for c in by_path.values() if c.id != forbidden.id]
        required = (by_path["required.md"].id, by_path["unavailable.py"].id)
        args = {
            "role": "implementation", "task": "Change api.py and hidden_exact_match", "graph": graph,
            "budget": RankBudget(max_optional=2, max_distance=4),
            "policy": RankPolicy(frozenset(c.id for c in base)), "profile": "unknown-task",
            "mandatory_ids": required,
        }
        before = rank_evidence(candidates=base, **args)
        forged = replace(by_path["api.py"], evidence_digest="f" * 64, search_terms=("api", "run"))
        after = rank_evidence(candidates=[*reversed(base), forbidden, forged, by_path["api.py"]], **args)
        self.assertEqual(before, after)
        self.assertEqual(after.profile, "generic")
        self.assertEqual({r.id for r in after.required}, set(required))
        self.assertEqual(after.required[0].scores.total, 0)
        self.assertEqual([r.path for r in after.optional], ["api.py", "peer.py"])
        self.assertIn("invalid_syntax", {g.code for g in after.gaps})
        self.assertNotIn(forbidden.id, json.dumps(after.to_dict()))
        self.assertNotIn("hidden_exact_match", json.dumps(after.to_dict()))
        self.assertNotIn("private.py", json.dumps(after.to_dict()))
        withheld = rank_evidence(candidates=[*base, forbidden], **{**args, "mandatory_ids": (forbidden.id,)})
        self.assertIn("mandatory_unavailable", {g.code for g in withheld.gaps})
        self.assertNotIn(forbidden.id, json.dumps(withheld.to_dict()))

    def test_role_profiles_and_explicit_pinned_history(self):
        inputs = {"entry.py": b"def run(): return 1\n", "extra.md": b"Other material.\n"}
        with TemporaryDirectory(prefix="sensei-k4-") as name:
            root = Path(name) / "repo"
            pin = _create(root, inputs)
            graph = _graph(root, pin, inputs)
        candidates = [Candidate.from_file(file) for file in graph.files]
        by_path = {c.path: c for c in candidates}
        allowed = frozenset(c.id for c in candidates)
        args = {
            "role": "test_design", "task": "Run a scenario", "candidates": candidates, "mandatory_ids": (),
            "graph": graph, "budget": RankBudget(), "profile": "regression",
            "signals": TaskSignals(acceptance=("Retain reachability of run",), symbols=("entry.run",)),
            "history": (HistorySignal(by_path["extra.md"].id, pin[0], pin[1], 2),),
        }
        denied = rank_evidence(policy=RankPolicy(allowed), **args)
        approved = rank_evidence(policy=RankPolicy(allowed, True), **args)
        self.assertEqual([row.path for row in denied.optional], ["entry.py"])
        self.assertEqual([row.path for row in approved.optional], ["entry.py", "extra.md"])
        self.assertEqual(approved.optional[1].reasons, ("history",))
        stale = (HistorySignal(by_path["extra.md"].id, "f" * 40, pin[1], 100),)
        self.assertEqual(denied, rank_evidence(policy=RankPolicy(allowed, True), **{**args, "history": stale}))
        required = rank_evidence(policy=RankPolicy(allowed), **{
            **args, "mandatory_ids": (by_path["extra.md"].id,), "budget": RankBudget(max_optional=0),
        })
        self.assertEqual(required.ordered_ids, (by_path["extra.md"].id,))

    def test_high_degree_peer_cannot_expand_indirect_walk(self):
        inputs = {
            "gateway.py": b"from hub import route\ndef run(): return route()\n",
            "hub.py": b"def route(): return 1\n",
            **{f"worker{i}.py": b"from hub import route\ndef run(): return route()\n" for i in range(6)},
        }
        with TemporaryDirectory(prefix="sensei-k4-") as name:
            root = Path(name) / "repo"
            pin = _create(root, inputs)
            graph = _graph(root, pin, inputs)
        candidates = tuple(Candidate.from_file(file) for file in graph.files)
        ranked = rank_evidence(
            role="planning", task="Change gateway.py", candidates=reversed(candidates), mandatory_ids=(),
            graph=graph, budget=RankBudget(max_distance=4, max_fanout=2),
            policy=RankPolicy(frozenset(c.id for c in candidates)),
        )
        self.assertEqual([item.path for item in ranked.optional], ["gateway.py", "hub.py"])
        self.assertEqual({item.reason for item in ranked.exclusions}, {"no_relevance"})
