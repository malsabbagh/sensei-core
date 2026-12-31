"""Private cache behavior with synthetic pinned repositories."""

import argparse
import errno
import io
import json
import os
import stat
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from sys import getrecursionlimit
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

from test_k1 import _create

from sensei_core.knowledge import _index_store as store
from sensei_core.knowledge import build_graph
from sensei_core.knowledge.index import Grant, IndexError, add_cli, index, inspect, prune
from sensei_core.privacy import PrivacyError

SOURCES = {
    "pkg/__init__.py": b"",
    "pkg/backend.py": b"def answer():\n    return 'discard-this-source-literal'\n",
    "pkg/service.py": b"from .backend import answer\ndef run(): return answer()\n",
}


class IndexFixture(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(TemporaryDirectory(prefix="sensei-k2-"))
        self.root = Path(temp).resolve()
        self.repo = self.root / "repository"
        self.pin = _create(self.repo, SOURCES)
        self.parent = self.root / "cache"
        self.grant = Grant("local-user", "demo", "0" * 64, tuple(SOURCES))

    def call(self, fn=index, **kwargs):
        args = {
            "commit": self.pin[0], "tree": self.pin[1], "grant": self.grant,
            "cache_parent": self.parent,
        }
        args.update(kwargs)
        return fn(self.repo, **args)

    def entry(self):
        return next(self.parent.glob(f"{store._DIRECTORY}/*/index.json"))


class IndexTests(IndexFixture):
    def test_old_resolver_cannot_supply_a_graph_hit(self):
        with (
            patch("sensei_core.knowledge.index.RESOLUTION_VERSION", 1),
            patch("sensei_core.knowledge._extract.RESOLUTION_VERSION", 1),
        ):
            self.assertEqual(self.call().report["status"], "stored")
            self.assertEqual(self.call(inspect)["status"], "hit")
        self.assertEqual(self.call(inspect)["reason"], "cache_absent")
        rebuilt = self.call()
        self.assertEqual(rebuilt.report["status"], "stored")
        self.assertEqual(rebuilt.graph.snapshot.resolution_version, 2)
        self.assertEqual(self.call().report["status"], "hit")

    def test_read_only_status_and_cold_warm_rebuild_parity(self):
        self.assertEqual(self.call(inspect)["reason"], "cache_absent")
        self.assertFalse(self.parent.exists())
        bypass = self.call(no_cache=True)
        self.assertFalse(self.parent.exists())
        self.assertEqual(bypass.report["status"], "bypassed")
        cold = self.call()
        self.assertEqual(cold.report["status"], "stored")
        self.assertEqual(cold.report["coverage"], "complete")
        self.assertEqual(cold.report["syntax_misses"], 3)
        path = self.entry()
        first = path.stat()
        self.assertEqual(self.call(inspect)["bytes"], first.st_size)
        warm = self.call()
        self.assertEqual(path.stat().st_mtime_ns, first.st_mtime_ns)
        self.assertEqual(warm.report["status"], "hit")
        self.assertEqual(warm.report["syntax_misses"], 0)
        self.assertGreater(warm.report["reused_facts"], 0)
        rebuilt = self.call(rebuild=True)
        for result in (cold, warm, rebuilt):
            self.assertEqual(bypass.graph.to_dict(), result.graph.to_dict())
        self.assertEqual(rebuilt.report["reason"], "rebuild")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(path.parent.parent.stat().st_mode), 0o700)
        self.assertNotIn(b"discard-this-source-literal", path.read_bytes())
        self.assertNotIn(os.fsencode(self.root), path.read_bytes())

    def test_conflicting_cache_options_refuse_before_authorization(self):
        with (
            patch("sensei_core.knowledge.index._authorize") as authorize,
            self.assertRaisesRegex(IndexError, "^conflicting_cache_options$"),
        ):
            self.call(no_cache=True, rebuild=True)
        authorize.assert_not_called()

    def test_separate_trust_scope_policy_and_repository(self):
        self.assertEqual(self.call().report["status"], "stored")
        for grant in (
            replace(self.grant, trust_domain="other"),
            replace(self.grant, policy_digest="1" * 64),
            replace(self.grant, paths=("pkg/service.py",)),
        ):
            with self.subTest(grant=grant):
                self.assertEqual(self.call(inspect, grant=grant)["status"], "miss")
                result = self.call(grant=grant)
                self.assertEqual(result.report["reused_facts"], 0)
                self.assertEqual({f.path for f in result.graph.files}, set(grant.paths))
        same_name = self.root / "another" / self.repo.name
        same_name.parent.mkdir()
        self.assertEqual(_create(same_name, SOURCES), self.pin)
        report = inspect(
            same_name, commit=self.pin[0], tree=self.pin[1], grant=self.grant,
            cache_parent=self.parent,
        )
        self.assertEqual(report["reason"], "cache_absent")

    def test_scope_and_pin_are_checked_before_opening_cache(self):
        with patch.object(store, "partition", side_effect=AssertionError("cache accessed")):
            with self.assertRaisesRegex(IndexError, "^unverified_pin$"):
                self.call(tree="1" * 40)
            with self.assertRaisesRegex(IndexError, "^invalid_grant$"):
                self.call(grant=replace(self.grant, paths=("../hidden.py",)))

    def test_privacy_refusal_precedes_staging(self):
        path = self.root / "other"
        # A synthetic token-shaped identifier survives AST extraction.
        symbol = "ghp_" + "x" * 24
        commit, tree = _create(path, {"sample.py": f"def {symbol}(): pass\n".encode()})
        with patch("sensei_core.knowledge.index.build_graph", wraps=build_graph) as build:
            result = index(
                path, commit=commit, tree=tree,
                grant=replace(self.grant, paths=("sample.py",)), cache_parent=self.parent,
            )
        build.assert_called_once()
        self.assertEqual((result.report["status"], result.report["reason"]),
                         ("refused", "privacy_refused"))
        self.assertNotIn(symbol, json.dumps(result.report))
        self.assertFalse(list(self.parent.glob(f"{store._DIRECTORY}/*/*")))

    def test_exception_before_publication_releases_cache_and_preserves_entry(self):
        initial = self.call()
        entry = self.entry()
        published = entry.read_bytes()
        lock = store._lock
        for step, rebuild in (("partition", False), ("_records", False), ("_build", True)):
            with self.subTest(step=step):
                locked = []
                failure = PrivacyError("synthetic_cache_failure")

                def lock_and_record(fd, *, exclusive, record=locked, fault=step, error=failure):
                    lock(fd, exclusive=exclusive)
                    record.append((fd, exclusive))
                    if fault == "partition" and exclusive:
                        raise error

                injection = (
                    nullcontext()
                    if step == "partition"
                    else patch(f"sensei_core.knowledge.index.{step}", side_effect=failure)
                )
                with (
                    patch.object(store, "_lock", side_effect=lock_and_record),
                    injection,
                    self.assertRaisesRegex(PrivacyError, "^synthetic_cache_failure$"),
                ):
                    self.call(rebuild=rebuild)
                leaked = []
                for fd, _ in locked:
                    try:
                        os.fstat(fd)
                    except OSError as exc:
                        self.assertEqual(exc.errno, errno.EBADF)
                    else:
                        os.close(fd)
                        leaked.append(fd)
                self.assertEqual(leaked, [], "Cache left locked descriptors open.")
                self.assertEqual([exclusive for _, exclusive in locked], [False, True])
                self.assertEqual(entry.read_bytes(), published)
                self.assertEqual(list(entry.parent.iterdir()), [entry])
                recovered = self.call()
                self.assertEqual(recovered.report["status"], "hit")
                self.assertEqual(recovered.graph, initial.graph)

    def test_interruption_and_competing_reader_keep_complete_snapshot(self):
        initial = self.call()
        path = self.entry()
        previous = path.read_bytes()
        waiting, release = Event(), Event()
        staged = path.with_name(store._PENDING)

        def interrupt(*_args, **_kwargs):
            waiting.set()
            if not release.wait(5):
                raise AssertionError("writer did not receive release")
            raise OSError("interrupted synthetic write")

        with (
            ThreadPoolExecutor(max_workers=1) as pool,
            patch.object(store.os, "replace", side_effect=interrupt),
        ):
            pending = pool.submit(self.call, rebuild=True)
            try:
                self.assertTrue(waiting.wait(5))
                self.assertEqual(staged.stat().st_nlink, 1)
                self.assertEqual(self.call(inspect)["reason"], "cache_busy")
                duplicate = self.call()
                self.assertEqual(duplicate.report["reason"], "cache_busy")
                self.assertEqual(duplicate.graph, initial.graph)
                self.assertEqual(prune(cache_parent=self.parent, apply=True, remove_all=True), {
                    "status": "cache_busy", "entries": 0, "bytes": 0,
                })
                self.assertEqual(previous, path.read_bytes())
            finally:
                release.set()
            self.assertEqual(pending.result(timeout=5).report["reason"], "cache_unavailable")
        self.assertEqual(previous, path.read_bytes())
        self.assertFalse(staged.exists())
        self.assertEqual(list(path.parent.iterdir()), [path])
        self.assertEqual(path.stat().st_nlink, 1)
        self.assertEqual(self.call().graph, initial.graph)

    def test_unsafe_paths_and_read_only_storage_fall_back(self):
        sibling = self.root / "data"
        sibling.mkdir()
        self.parent.symlink_to(sibling, target_is_directory=True)
        self.assertEqual(self.call().report["status"], "miss")
        self.assertEqual(list(sibling.iterdir()), [])
        self.parent.unlink()
        self.assertEqual(self.call(cache_parent=self.repo / "cache").report["status"], "miss")
        self.assertFalse((self.repo / "cache").exists())
        self.assertEqual(
            self.call(cache_parent=self.parent, workspace_root=self.root).report["reason"],
            "unsafe_cache",
        )
        with patch.object(store.os, "mkdir", side_effect=PermissionError("read-only")):
            result = self.call()
        self.assertEqual(result.report["reason"], "cache_unavailable")
        self.assertEqual(result.graph, self.call(no_cache=True).graph)

    def test_workspace_overlap_is_refused_in_both_directions(self):
        workspace = self.root / "workspace"
        workspace.mkdir()
        parent = workspace / "nested"
        result = self.call(cache_parent=parent, workspace_root=workspace)
        self.assertEqual((result.report["status"], result.report["reason"]), ("miss", "unsafe_cache"))
        self.assertFalse(parent.exists())

        self.assertEqual(self.call(workspace_root=workspace).report["status"], "stored")
        entry = self.entry()
        workspace_inside_cache = entry.parent / "workspace"
        workspace_inside_cache.mkdir()
        result = self.call(workspace_root=workspace_inside_cache)
        self.assertEqual((result.report["status"], result.report["reason"]), ("miss", "unsafe_cache"))
        self.assertTrue(entry.is_file())

    def test_workspace_overlap_is_refused_through_case_aliases(self):
        workspace = self.root / "Workspace"
        workspace.mkdir()
        alias = workspace.with_name("workspace")
        if not alias.exists() or not alias.samefile(workspace):
            self.skipTest("requires a case-insensitive filesystem")

        parent = alias / "nested"
        result = self.call(cache_parent=parent, workspace_root=workspace)
        self.assertEqual((result.report["status"], result.report["reason"]), ("miss", "unsafe_cache"))
        self.assertFalse(parent.exists())

        # Establish a valid cache before supplying a workspace inside its physical root.
        self.assertEqual(self.call(cache_parent=workspace).report["status"], "stored")
        cache = workspace / store._DIRECTORY
        entry, = cache.glob("*/index.json")
        published = entry.read_bytes()
        workspace_inside_cache = cache / "new-workspace"
        workspace_inside_cache.mkdir()
        options = {"cache_parent": alias, "workspace_root": workspace_inside_cache}
        result = self.call(**options)
        self.assertEqual((result.report["status"], result.report["reason"]), ("miss", "unsafe_cache"))
        self.assertEqual(self.call(inspect, **options)["reason"], "unsafe_cache")
        self.assertEqual(prune(apply=True, remove_all=True, **options)["status"], "unsafe_cache")
        self.assertEqual(entry.read_bytes(), published)

    def test_corruption_schema_and_hardlink_recovery(self):
        self.assertEqual(self.call().report["status"], "stored")
        path = self.entry()
        path.write_bytes(b"malformed snapshot")
        self.assertEqual(self.call(inspect)["reason"], "cache_corrupt")
        self.assertEqual(self.call().report["reason"], "cache_corrupt")
        module = "sensei_core.knowledge.index._SCHEMA"
        with patch(module, 2):
            self.assertEqual(self.call(inspect)["reason"], "cache_schema_changed")
            self.assertEqual(self.call().report["reason"], "cache_schema_changed")
            self.assertEqual(self.call(inspect)["status"], "hit")
        evidence = self.root / "checkpoint.json"
        evidence.write_bytes(b"native fixture evidence")
        evidence.chmod(0o600)
        path.unlink()
        path.hardlink_to(evidence)
        result = self.call()
        self.assertEqual(result.report["reason"], "unsafe_cache")
        self.assertEqual(prune(cache_parent=self.parent, apply=True, remove_all=True)["entries"], 0)
        self.assertEqual(evidence.read_bytes(), b"native fixture evidence")

    def test_corrupt_graph_hydration_misses_and_recovers(self):
        initial = self.call()
        path = self.entry()
        original = path.read_bytes()
        record = json.loads(original.partition(b"\n")[2])
        record["records"]["snapshots"][0]["graph"]["files"][0]["status"] = [[None]]
        payload = store._canonical(record)
        corrupt = sha256(payload).hexdigest().encode("ascii") + b"\n" + payload
        path.write_bytes(corrupt)

        self.assertEqual(self.call(inspect)["reason"], "cache_corrupt")
        self.assertEqual(path.read_bytes(), corrupt)
        rebuilt = self.call()
        self.assertEqual(
            (rebuilt.report["status"], rebuilt.report["reason"]), ("stored", "cache_corrupt"),
        )
        self.assertEqual(rebuilt.graph, initial.graph)

        with patch("sensei_core.knowledge.index._unpack", side_effect=RecursionError):
            self.assertEqual(self.call(inspect)["reason"], "cache_corrupt")
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse(path.with_name(store._PENDING).exists())

    def test_cyclic_cached_class_binding_reparses_with_cold_graph_parity(self):
        repository = self.root / "scopes"
        files = {
            "pkg.py": (
                b"class C:\n"
                b"    class Nested:\n"
                b"        def helper(self): return 1\n"
                b"        def run(self): return self.helper()\n"
                b"from pkg import C as Imported\n"
                b"def dispatch(value): return Imported.Nested.run(value)\n"
            ),
        }
        commit, tree = _create(repository, files)
        cache = {}
        options = {"commit": commit, "tree": tree, "paths": tuple(files), "syntax_cache": cache}
        cold = build_graph(repository, **options)
        self.assertFalse(cold.gaps)
        with patch("sensei_core.knowledge._extract.collect", side_effect=AssertionError("valid syntax was reparsed")):
            self.assertEqual(build_graph(repository, **options), cold)

        cached, = cache.values()
        class_binding, = cached["scopes"][0][-1]["C"]
        cached["scopes"][class_binding[2]][-1]["C"] = [class_binding]
        imported, = [row for row in cached["references"] if row[-1]]
        imported[-1] = "pkg" + ".C" * (getrecursionlimit() + 32)

        self.assertEqual(build_graph(repository, **options), cold)
        with patch("sensei_core.knowledge._extract.collect", side_effect=AssertionError("repaired syntax was reparsed")):
            self.assertEqual(build_graph(repository, **options), cold)

    def test_prune_preview_ages_and_recovers_cache_files_only(self):
        self.call()
        path = self.entry()
        staging = path.with_name(store._PENDING)
        staging.write_bytes(b"abandoned synthetic staging")
        staging.chmod(0o600)
        evidence = self.root / "immutable-evidence.json"
        evidence.write_bytes(b"native evidence")
        self.assertEqual(prune(cache_parent=self.parent)["entries"], 1)
        self.assertTrue(staging.exists())
        self.assertEqual(prune(cache_parent=self.parent, apply=True)["entries"], 1)
        self.assertFalse(staging.exists())
        self.assertTrue(path.exists())
        os.utime(path, (1, 1))
        self.assertEqual(self.call(inspect)["reason"], "cache_expired")
        preview = prune(cache_parent=self.parent)
        self.assertEqual(preview["entries"], 1)
        self.assertTrue(path.exists())
        self.assertEqual(prune(cache_parent=self.parent, apply=True)["bytes"], preview["bytes"])
        self.assertFalse(path.exists())
        self.assertEqual(evidence.read_bytes(), b"native evidence")
        self.assertEqual(self.call().report["status"], "stored")

    def test_commands_register_below_knowledge(self):
        parser = argparse.ArgumentParser()
        commands = parser.add_subparsers(required=True)
        knowledge = commands.add_parser("knowledge")
        add_cli(knowledge.add_subparsers(required=True))
        for command, expected in (("inspect", "miss"), ("index", "stored"), ("prune", "preview")):
            inputs = ["knowledge", command, "--cache-parent", str(self.parent)]
            if command != "prune":
                inputs += [
                    "--repo", str(self.repo), "--commit", self.pin[0], "--tree", self.pin[1],
                    "--trust-domain", self.grant.trust_domain, "--repository-id",
                    self.grant.repository_id, "--policy-digest", self.grant.policy_digest,
                    *(item for path in self.grant.paths for item in ("--allow", path)),
                ]
            args = parser.parse_args(inputs)
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(args.handler(args), 0)
            self.assertEqual(json.loads(output.getvalue())["status"], expected)
            self.assertNotIn(str(self.root), output.getvalue())


if __name__ == "__main__":
    unittest.main()
