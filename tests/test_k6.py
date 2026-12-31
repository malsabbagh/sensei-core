import json
import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from importlib.metadata import PackageNotFoundError
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from test_k1 import _create, _graph

from evaluation.knowledge.compare import (
    FtsIndex,
    Unavailable,
    _neighbors,
    check_scip_receipt,
    components,
    overlap_rank,
    pagerank,
    run_comparison,
    safe_metadata,
    traversal_rank,
)
from sensei_core.benchmark import run


class EvaluationTests(unittest.TestCase):
    def test_comparison_rejects_changed_candidate_scope_before_graph_reuse(self):
        def vary_scope(selector, *, split):
            def changed(request):
                selector(request)
                return selector(replace(request, candidates=request.candidates[:-1]))

            return run(changed, split=split)

        with (
            patch("evaluation.knowledge.compare.run", side_effect=vary_scope),
            self.assertRaisesRegex(ValueError, "^comparison_scope_changed$"),
        ):
            run_comparison()

    def test_feature_probes_and_unavailable_fts5(self):
        connection = Mock()
        connection.execute.side_effect = sqlite3.OperationalError("no such module: fts5")
        with self.assertRaisesRegex(Unavailable, "^fts5_unavailable$"):
            FtsIndex(connection, {})
        with (
            patch("evaluation.knowledge.compare.metadata.version", side_effect=PackageNotFoundError),
            patch("evaluation.knowledge.compare.sqlite3.connect", return_value=connection),
        ):
            profile = components()
        for package in ("tree-sitter", "tree-sitter-python", "tree-sitter-typescript", "networkx"):
            self.assertIsNone(profile[package])
        self.assertEqual(profile["fts5"], "fts5_unavailable")

    def test_lexical_comparators_use_stable_ties(self):
        rows = {"z.py": frozenset({"retry"}), "a.py": frozenset({"retry"})}
        expected = ("a.py", "z.py")
        self.assertEqual(overlap_rank(rows, {"retry"}), expected)
        with closing(sqlite3.connect(":memory:")) as connection:
            try:
                index = FtsIndex(connection, rows)
            except Unavailable:
                self.skipTest("FTS5 unavailable in this SQLite build")
            self.assertEqual(index.rank({"retry"}), expected)
            self.assertEqual(index.rank({"forbidden"}), ())
            with self.assertRaisesRegex(ValueError, "invalid_fts_query"):
                index.rank({'retry" OR "forbidden'})
            self.assertGreater(index.allocated_bytes(), 0)

    def test_scoped_graph_cycle_hub_and_malformed_syntax(self):
        inputs = {
            "gateway.py": b"from hub import route\ndef run(): return route()\n",
            "hub.py": b"from gateway import run\ndef route(): return run()\n",
            "malformed.py": b"def f(:\n",
            "denied.py": b"from hub import route\ndef secret(): return route()\n",
            **{f"worker{i:02}.py": b"from hub import route\ndef work(): return route()\n" for i in range(13)},
        }
        with TemporaryDirectory(prefix="sensei-k6-fixture-") as name:
            root = Path(name) / "repo"
            pins = _create(root, inputs)
            graph = _graph(root, pins, inputs)
        allowed = set(inputs) - {"denied.py"}
        eligible = safe_metadata(graph, allowed, {"denied.py": ("secret",)})
        self.assertNotIn("denied.py", eligible)
        self.assertNotIn("secret", {term for entry in eligible.values() for term in entry})
        neighbors = _neighbors(graph, allowed)
        self.assertFalse(any("denied.py" in links for links in neighbors.values()))
        self.assertEqual(traversal_rank(neighbors, ("gateway.py",)), ("gateway.py", "hub.py"))
        ranked = pagerank(neighbors, ("gateway.py",))
        self.assertEqual(ranked, pagerank(neighbors, ("gateway.py",)))
        self.assertEqual(set(ranked), allowed - {"malformed.py"})
        self.assertIn("invalid_syntax", {gap.code for gap in graph.gaps})

    def test_scip_provenance_preflight_reports_stale_or_denied_generically(self):
        inputs = {"subject.py": b"def f(): pass\n", "peer.py": b"def peer(): pass\n"}
        with TemporaryDirectory(prefix="sensei-k6-receipt-") as name:
            root = Path(name) / "repo"
            pins = _create(root, inputs)
            graph = _graph(root, pins, inputs)
        files = {file.path: file.blob for file in graph.files}
        producers = {("fixture-producer", "1.0")}
        allowed = {"subject.py"}
        receipt = {
            "version": 1, "producer": ["fixture-producer", "1.0"], "commit": pins[0],
            "tree": pins[1], "files": {"subject.py": files["subject.py"]},
        }
        variants = (
            (receipt, "validated_receipt"),
            ({**receipt, "tree": "f" * 40}, "stale_snapshot"),
            ({**receipt, "files": files}, "unavailable_evidence"),
            ({**receipt, "producer": ["opaque", "2"]}, "producer_unavailable"),
        )
        for value, status in variants:
            self.assertEqual(check_scip_receipt(json.dumps(value).encode(), graph, allowed, producers), status)
        self.assertEqual(check_scip_receipt(b'{"version":1,"version":2}', graph, allowed, producers),
                         "invalid_receipt")
