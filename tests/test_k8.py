import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from test_k1 import _create, _graph

from evaluation.knowledge.semantic import VectorIndex, evaluate_case, run_synthetic


class SemanticExperimentTests(unittest.TestCase):
    def test_frozen_synthetic_comparison_preserves_obligation_and_limits(self):
        report = run_synthetic()
        self.assertEqual(report["model_qualification"], "deferred_no_approved_encoder")
        self.assertEqual((report["provider_calls"], report["persistent_bytes"]), (0, 0))
        self.assertEqual(len(report["synthetic"]), 5)
        for item in report["synthetic"].values():
            self.assertEqual(item["status"], "synthetic_only")
            self.assertEqual(item["cache_misses"], 2)
            for result in item["methods"].values():
                self.assertEqual(result["paths"][0], "contract.md")
                self.assertEqual(len(result["ids"]), len(result["paths"]))
                self.assertLessEqual(len(result["ids"]), 2)
                self.assertLessEqual(result["bytes"], 300)
        abbreviation = report["synthetic"]["abbreviation"]["methods"]
        self.assertEqual(abbreviation["lexical_graph"]["recall"], 0)
        self.assertEqual(abbreviation["synthetic_dense"]["recall"], 1)
        ambiguous = report["synthetic"]["ambiguous"]["methods"]
        self.assertEqual(ambiguous["synthetic_dense"]["recall"], 0)

    def test_revoked_changed_deleted_and_expired_vectors_are_excluded(self):
        inputs = {
            "public.py": b"def f(): return 1\n",
            "peer.py": b"def g(): return 2\n",
            "contract.md": b"Keep the contract.\n",
        }
        changed = {"public.py": b"def f(): return 5\n", "contract.md": inputs["contract.md"]}
        with TemporaryDirectory(prefix="sensei-k8-test-") as name:
            base = Path(name)
            root = base / "initial"
            graph = _graph(root, _create(root, inputs), inputs)
            second = base / "changed"
            changed_graph = _graph(second, _create(second, changed), changed)
        source = {p: b.decode() for p, b in inputs.items()}
        seen = []

        def encoder(data):
            text = json.loads(data)["text"]
            seen.append(text)
            return {"coordinates": [3, 0, 0] if text == source["peer.py"] else [1, 0, 0]}

        args = {
            "graph": graph, "repository": "sample", "authorization": "granted", "path_grant": frozenset(source),
            "source": source, "task": "Fix public.py.", "mandatory": ("contract.md",), "count": 2,
            "budget": 300, "cache": VectorIndex(), "encoder": encoder,
        }
        original = evaluate_case(**args, tick=0)
        self.assertEqual(original["methods"]["synthetic_dense"]["paths"], ("contract.md", "peer.py"))
        same = evaluate_case(**{**args, "repository": "another"}, tick=0)
        self.assertEqual(same["cache_misses"], 2)
        self.assertEqual(same["vector_bytes"], original["vector_bytes"])
        narrowed = {**args, "path_grant": frozenset({"public.py", "contract.md"}), "authorization": "narrow"}
        seen.clear()
        other = evaluate_case(**{**narrowed, "repository": "another"}, tick=0)
        self.assertEqual(other["cache_misses"], 1)
        self.assertNotIn(source["peer.py"], seen)
        self.assertNotIn("peer.py", json.dumps(other))
        self.assertEqual(evaluate_case(**args, tick=0)["cache_misses"], 0)
        seen.clear()
        ranked = evaluate_case(**narrowed, tick=1)
        self.assertNotIn(source["peer.py"], seen)
        self.assertNotIn("peer.py", json.dumps(ranked))
        self.assertEqual(ranked["methods"]["synthetic_dense"]["paths"], ("contract.md", "public.py"))
        self.assertEqual(ranked["cache_misses"], 1)
        self.assertEqual(evaluate_case(**narrowed, tick=2)["cache_misses"], 0)
        fallback = evaluate_case(**{**narrowed, "encoder": None}, tick=2)
        self.assertEqual(fallback["methods"], {"lexical_graph": ranked["methods"]["lexical_graph"]})
        self.assertEqual(evaluate_case(**narrowed, tick=5)["cache_misses"], 1)
        revision = evaluate_case(**{
            **narrowed, "graph": changed_graph, "source": {p: b.decode() for p, b in changed.items()},
        }, tick=6)
        self.assertNotEqual(revision["snapshot"], ranked["snapshot"])
        self.assertEqual(revision["cache_misses"], 1)
        self.assertEqual(revision["vector_bytes"], 7)

    def test_invalid_encoder_records_never_enter_cache(self):
        source = {"public.py": "def f(): return 1\n", "contract.md": "Keep the contract.\n"}
        with TemporaryDirectory(prefix="sensei-k8-test-") as name:
            root = Path(name) / "repo"
            pins = _create(root, {path: value.encode() for path, value in source.items()})
            graph = _graph(root, pins, source)
        for invalid in (
            {}, {"coordinates": [0, 1]}, {"coordinates": [True, 0, 0]},
            {"coordinates": [float("nan"), 0, 0]}, {"coordinates": [2048, 0, 0]},
        ):
            with self.subTest(response=invalid):
                args = {
                    "graph": graph, "repository": "sample", "authorization": "test",
                    "path_grant": frozenset(source), "source": source, "task": "Fix public.py.",
                    "mandatory": ("contract.md",), "count": 2, "budget": 300,
                    "cache": VectorIndex(), "tick": 0,
                }
                with self.assertRaises(ValueError):
                    evaluate_case(**args, encoder=lambda _, response=invalid: response)
                valid = evaluate_case(**args, encoder=lambda _: {"coordinates": [1, 0, 0]})
                self.assertEqual(valid["cache_misses"], 1)

    def test_privacy_boundary_filters_query_and_corpus_before_encoder(self):
        source = {
            "public.py": "def f(): return 1\n",
            "receipt.py": "# synthetic reply to test@example.org\n",
            "contract.md": "Keep the contract.\n",
        }
        with TemporaryDirectory(prefix="sensei-k8-test-") as name:
            root = Path(name) / "repo"
            pins = _create(root, {path: value.encode() for path, value in source.items()})
            graph = _graph(root, pins, source)
        seen = []

        def encoder(data):
            seen.append(data)
            return {"coordinates": [1, 0, 0]}

        args = {
            "graph": graph, "repository": "test", "authorization": "synthetic", "path_grant": frozenset(source),
            "source": source, "task": "Fix public.py.", "mandatory": ("contract.md",), "count": 2,
            "budget": 300, "cache": VectorIndex(), "encoder": encoder, "tick": 0,
        }
        ranked = evaluate_case(**args)
        self.assertNotIn("receipt.py", json.dumps(ranked))
        self.assertEqual(len(seen), 2)
        self.assertTrue(all(b"test@example.org" not in payload for payload in seen))
        seen.clear()
        refused = evaluate_case(**{**args, "task": "Reply to test@example.org"})
        self.assertEqual(refused["status"], "privacy_hold")
        self.assertEqual(refused["methods"], {})
        self.assertEqual(seen, [])
        held = evaluate_case(**{**args, "mandatory": ("receipt.py",)})
        self.assertTrue(all(result["decision"] == "hold" for result in held["methods"].values()))
        self.assertEqual(seen, [])
        self.assertNotIn("receipt.py", json.dumps(held))
