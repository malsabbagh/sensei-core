"""Incremental parity and independently scoped impact on synthetic histories."""

import argparse
import io
import json
from contextlib import redirect_stdout
from dataclasses import replace
from unittest.mock import patch

from test_k1 import _git, _named_edges
from test_k2 import SOURCES, IndexFixture

from sensei_core.knowledge import DocumentLink, build_graph
from sensei_core.knowledge import _index_store as store
from sensei_core.knowledge.index import add_cli, inspect, refresh


class RefreshTests(IndexFixture):
    def revision(self, ref, sources, *, parent=None, merge=None):
        parent = self.pin[0] if parent is None else parent
        packet = bytearray(
            f"commit refs/heads/{ref}\n"
            "committer Fixture <fixture@example.invalid> 1700000001 +0000\n"
            f"data 7\nfixture\nfrom {parent}\n".encode()
        )
        if merge:
            packet.extend(f"merge {merge}\n".encode())
        packet.extend(b"deleteall\n")
        for path, value in sorted(sources.items()):
            mode, data = value if isinstance(value, tuple) else ("100644", value)
            packet.extend(f"M {mode} inline {path}\ndata {len(data)}\n".encode() + data + b"\n")
        _git(self.repo, "fast-import", "--quiet", "--done", payload=bytes(packet) + b"done\n")
        head = f"refs/heads/{ref}"
        return tuple(_git(self.repo, "rev-parse", head, f"{head}^{{tree}}").decode().splitlines())

    def update(self, target, *, base=None, grant=None, **options):
        base = self.pin if base is None else base
        return refresh(
            self.repo, base_commit=base[0], base_tree=base[1],
            commit=target[0], tree=target[1], grant=self.grant if grant is None else grant,
            cache_parent=self.parent, **options,
        )

    def assert_cold_parity(self, result, pin, *, grant=None, **options):
        grant = self.grant if grant is None else grant
        cold = build_graph(self.repo, commit=pin[0], tree=pin[1], paths=grant.paths, **options)
        self.assertEqual(result.graph.to_dict(), cold.to_dict())

    def test_one_line_edit_reuses_syntax_and_reports_transitive_impact(self):
        fixture = {
            **SOURCES,
            "tests/test_service.py": b"from pkg.service import run\ndef test_run(): return run()\n",
            "spare/__init__.py": b"",
            "spare/quiet.py": b"def quiet(): return 3\n",
            "docs/adr-1.md": b"Synthetic interpretation.\n",
        }
        self.pin = self.revision("fixture", fixture)
        self.grant = replace(self.grant, paths=tuple(fixture))
        docs = (DocumentLink("docs/adr-1.md", ("pkg/backend.py",), "adr", True),)
        after = {**fixture, "pkg/backend.py": b"def answer():\n    return 9\n"}
        target = self.revision("changed", after)
        first = self.call(documents=docs)
        self.assertEqual(first.report["syntax_misses"], 5)

        result = self.update(target, documents=docs)
        self.assert_cold_parity(result, target, documents=docs)
        self.assertEqual(result.report["base_status"], "hit")
        self.assertEqual(result.report["syntax_hits"], 5)
        self.assertEqual(result.report["syntax_misses"], 1)
        self.assertEqual(result.report["inventory_changes"], 1)
        self.assertGreater(result.report["recomputed_relationships"], 0)
        self.assertEqual(result.impact.changed_paths, ("pkg/backend.py",))
        self.assertEqual({change.path for change in result.impact.changed_facts}, {"pkg/backend.py"})
        self.assertIn("pkg/service.py", result.impact.callers)
        self.assertIn("tests/test_service.py", result.impact.tests)
        self.assertEqual(len(result.impact.policy_ids), 1)
        self.assertNotIn("spare/quiet.py", result.impact.affected_paths)
        self.assertGreater(result.report["bytes"], 0)

        # Both the live Graph value and the cold pinned result survive cache eviction.
        prune_result = store.prune(
            store.cache_parent(self.parent, None), apply=True, remove_all=True,
        )
        self.assertEqual(prune_result["entries"], 1)
        self.assert_cold_parity(result, target, documents=docs)
        self.assertEqual(self.call(inspect, documents=docs)["status"], "miss")

    def test_identical_tree_new_commit_branch_merge_and_rollback(self):
        self.call()
        same = self.revision("same", SOURCES)
        self.assertEqual(same[1], self.pin[1])
        self.assertNotEqual(same[0], self.pin[0])
        result = self.update(same)
        self.assert_cold_parity(result, same)
        self.assertEqual(result.report["syntax_misses"], 0)
        self.assertEqual(result.report["recomputed_relationships"], 0)
        self.assertEqual(result.impact.changed_paths, ())
        self.assertEqual(result.graph.snapshot.commit, same[0])

        changed = {**SOURCES, "pkg/backend.py": ("100755", SOURCES["pkg/backend.py"])}
        branch = self.revision("branch", changed)
        merged = self.revision("merged", changed, parent=same[0], merge=branch[0])
        for base, target in ((same, branch), (branch, merged), (merged, self.pin)):
            with self.subTest(target=target):
                result = self.update(target, base=base)
                self.assert_cold_parity(result, target)
                self.assertEqual(result.report["syntax_misses"], 0)
                if base[1] != target[1]:
                    self.assertEqual(result.impact.changed_paths, ("pkg/backend.py",))
                else:
                    self.assertEqual(result.impact.changed_paths, ())

    def test_move_add_delete_initializer_and_policy_edits(self):
        repo = {
            **SOURCES,
            "pkg/service.py": (
                b"from .backend import answer\nfrom .future import verify\n"
                b"def run(): return answer() or verify()\n"
            ),
            "pkg/victim.py": b"def old_owner(): pass\n",
            "docs/adr-9.md": b"Initial record.\n",
        }
        self.pin = self.revision("original", repo)
        moved_path = "spare/backend.py"
        new_path = "pkg/future.py"
        self.grant = replace(self.grant, paths=(*repo, moved_path, new_path, "spare/__init__.py"))
        docs = (DocumentLink("docs/adr-9.md", ("pkg/service.py",), "adr", True),)
        self.call(documents=docs)
        after = {
            **repo, moved_path: repo["pkg/backend.py"],
            new_path: b"def verify(): return True\n",
            "spare/__init__.py": b"", "docs/adr-9.md": b"Updated record.\n",
        }
        del after["pkg/backend.py"], after["pkg/victim.py"], after["pkg/__init__.py"]
        target = self.revision("mutation", after)
        result = self.update(target, documents=docs)
        self.assert_cold_parity(result, target, documents=docs)
        self.assertEqual(result.report["syntax_misses"], 1)
        self.assertGreaterEqual(result.report["syntax_hits"], 2)
        paths = {file.path: file for file in result.graph.files}
        self.assertNotIn("pkg/victim.py", paths)
        self.assertNotIn("pkg/backend.py", paths)
        self.assertEqual(paths[moved_path].module, "spare.backend")
        self.assertIn(("pkg/service.py", new_path, "call", False), _named_edges(result.graph))
        self.assertIn("pkg/service.py", result.impact.affected_paths)
        self.assertTrue(any(edge.code == "missing_peer" for edge in result.impact.unknown_edges))
        self.assertIn("docs/adr-9.md", result.impact.changed_paths)
        self.assertEqual(len(result.impact.policy_ids), 2)

    def test_impact_is_incomplete_when_either_revision_has_an_unresolved_call(self):
        path = "pkg/service.py"
        changed = {**SOURCES, path: (
            b"def run():\n"
            b"    def nested(): return 1\n"
            b"    return nested.member()\n"
        )}
        target = self.revision("dynamic-call", changed)
        forward = self.update(target, no_cache=True)
        self.assertEqual(forward.impact.status, "incomplete")
        self.assertEqual(forward.report["impact_status"], "incomplete")
        call, = (fact for file in forward.graph.files if file.path == path
                 for fact in file.facts if fact.kind == "call")
        self.assertEqual(
            [(gap.revision, gap.path, gap.code, gap.fact_id) for gap in forward.impact.unknown_edges],
            [("target", path, "dynamic_reference", call.id)],
        )

        rollback = self.update(self.pin, base=target, no_cache=True)
        self.assertEqual(rollback.impact.status, "incomplete")
        self.assertFalse(rollback.graph.gaps)
        self.assertEqual(
            [(gap.revision, gap.code, gap.fact_id) for gap in rollback.impact.unknown_edges],
            [("base", "dynamic_reference", call.id)],
        )

    def test_cycles_and_consumer_scope(self):
        a, b = "pkg/alpha.py", "pkg/beta.py"
        fixture = {
            **SOURCES,
            a: b"from .beta import b\ndef a(): return b()\n",
            b: b"from .alpha import a\ndef b(): return a()\n",
        }
        self.pin = self.revision("cycle-base", fixture)
        self.grant = replace(self.grant, paths=tuple(fixture))
        self.call()
        fixture[a] += b"\n"
        target = self.revision("cycle-target", fixture)
        broad = self.update(target)
        self.assert_cold_parity(broad, target)
        self.assertEqual(set(broad.impact.affected_paths), {a, b})
        narrow = replace(self.grant, paths=(b,))
        reduced = self.update(target, grant=narrow)
        self.assert_cold_parity(reduced, target, grant=narrow)
        self.assertEqual(reduced.report["base_status"], "stored")
        self.assertEqual(reduced.impact.changed_paths, ())
        self.assertEqual(reduced.impact.status, "incomplete")
        self.assertNotIn(a, repr(reduced.impact))
        self.assertEqual([file.path for file in reduced.graph.files], [b])

    def test_interrupted_refresh_and_unavailable_base(self):
        original = self.call()
        changed = {**SOURCES, "pkg/backend.py": b"def answer(): return 7\n"}
        target = self.revision("changed", changed)
        with patch.object(store.os, "replace", side_effect=OSError("synthetic interruption")):
            failed = self.update(target)
        self.assertEqual(failed.report["reason"], "cache_unavailable")
        self.assert_cold_parity(failed, target)
        self.assertEqual(self.call().graph, original.graph)
        self.assertEqual(self.call(inspect, commit=target[0], tree=target[1])["reason"], "tree_miss")
        self.assertFalse(self.entry().with_name(store._PENDING).exists())
        available = self.update(target, base=("1" * 40, "2" * 40))
        self.assert_cold_parity(available, target)
        self.assertEqual(available.impact.status, "base_unavailable")
        self.assertEqual(available.report["base_status"], "unverified")

    def test_option_change_uses_fresh_partition(self):
        self.call()
        target = self.revision("same", SOURCES)
        for opts in (
            {"module_roots": (".",)},
            {"grant": replace(self.grant, policy_digest="1" * 64)},
            {"grant": replace(self.grant, trust_domain="other")},
        ):
            options = {**opts}
            grant = options.pop("grant", self.grant)
            result = self.update(target, grant=grant, **options)
            self.assert_cold_parity(result, target, grant=grant, **options)
            self.assertEqual(result.report["base_syntax_misses"], 3)
            self.assertEqual(result.report["syntax_misses"], 0)


    def test_workspace_marker_blocks_cache_and_regular_to_symlink_drops_edges(self):
        protected = self.root / "evidence"
        protected.mkdir()
        marker = protected / "workspace.v1.json"
        marker.write_text("{}")
        denied = self.call(cache_parent=protected / "runs")
        self.assertEqual(denied.report["reason"], "unsafe_cache")
        self.assertEqual(list(protected.iterdir()), [marker])

        self.call()
        sources = {**SOURCES, "pkg/backend.py": ("120000", b"../unpermitted.py")}
        target = self.revision("symlink", sources)
        result = self.update(target)
        self.assert_cold_parity(result, target)
        self.assertEqual(result.report["syntax_misses"], 0)
        self.assertEqual(result.impact.changed_paths, ("pkg/backend.py",))
        self.assertNotIn(
            ("pkg/service.py", "pkg/backend.py", "call", False), _named_edges(result.graph),
        )
        self.assertTrue(any(edge.code == "symlink" for edge in result.impact.unknown_edges))

    def test_refresh_cli_reports_safe_counts(self):
        parser = argparse.ArgumentParser()
        add_cli(parser.add_subparsers(required=True))
        args = parser.parse_args([
            "refresh", "--cache-parent", str(self.parent), "--repo", str(self.repo),
            "--base-commit", self.pin[0], "--base-tree", self.pin[1],
            "--commit", self.pin[0], "--tree", self.pin[1],
            "--trust-domain", self.grant.trust_domain, "--repository-id",
            self.grant.repository_id, "--policy-digest", self.grant.policy_digest,
            "--allow", "pkg/service.py",
        ])
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(args.handler(args), 0)
        self.assertNotIn(str(self.root), output.getvalue())
        self.assertEqual(json.loads(output.getvalue())["inventory_changes"], 0)
