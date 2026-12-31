"""Offline interchange with independently authorized readers."""

import copy
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from evaluation.snapshots.compare import exercise
from sensei_core.artifacts import SnapshotError, create_snapshot, export_snapshot, verify_snapshot
from sensei_core.artifacts.wire import canonical, identity
from sensei_core.benchmark.histories import _git, build_history


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.root = self.base / "repo"
        commit, tree, files = build_history(self.root, "north")
        self.roots = {"app": self.root}
        self.grant = {
            "producer": "sensei-core",
            "extractor": "python-ast.v1",
            "scope_digest": "1" * 64,
            "policy_digest": "2" * 64,
            "repositories": [{"id": "app", "commit": commit, "tree": tree}],
            "paths": {"app": ["service.py", "gateway.py"]},
        }
        self.claim = {
            "repo": "app",
            "path": "service.py",
            "start": 3,
            "end": 3,
            "kind": "symbol",
            "subject": "fetch",
            "target": "",
            "origin": "observed",
            "confidence": "exact",
        }
        self.pin = hashlib.sha256(files["service.py"].encode()).hexdigest()
        self.artifact = create_snapshot(grant=self.grant, roots=self.roots, facts=[self.claim])
        self.consumer = {**self.grant, "snapshot_digest": self.artifact["digest"]}

    def check(self, raw=None, grant=None):
        if raw is None:
            raw = canonical(self.artifact)
        return verify_snapshot(raw, grant=grant or self.consumer, roots=self.roots)

    def test_pinned_private_exchange(self):
        self.assertEqual(self.artifact["facts"][0]["evidence_digest"], self.pin)
        self.assertNotIn(b"def fetch", canonical(self.artifact))
        self.assertNotIn(b"client.py", canonical(self.artifact))
        out = self.base / "immutable"
        out.mkdir(mode=0o700)
        target = export_snapshot(out, self.artifact, grant=self.consumer, roots=self.roots)
        self.assertEqual(target.name, self.artifact["digest"])
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.check(target.read_bytes())["status"], "verified")
        self.assertEqual(
            export_snapshot(out, self.artifact, grant=self.consumer, roots=self.roots), target
        )
        self.assertEqual(list(out.iterdir()), [target])

    def test_reader_comparison_requires_probe_specific_refusals(self):
        inputs = (self.artifact, self.consumer, self.roots)
        genuine = exercise(verify_snapshot, *inputs)
        self.assertTrue(genuine["passed"])
        self.assertEqual(genuine["results"]["missing_root"], "denied")

        invalid_refusals = dict.fromkeys(genuine["results"], "invalid")
        invalid_refusals["allowed"] = "verified"
        for case, statuses in (
            ("all_negative_probes", invalid_refusals),
            ("scope_change", genuine["results"] | {"scope_change": "invalid"}),
        ):
            with self.subTest(case=case):
                reader = Mock(side_effect=[{"status": status} for status in statuses.values()])
                result = exercise(reader, *inputs)
                self.assertEqual(result["results"], statuses)
                self.assertFalse(result["passed"])

    def test_each_consumer_needs_a_current_grant(self):
        for changes, status in [
            ({"producer": "other"}, "denied"),
            ({"extractor": "other"}, "incompatible"),
            ({"paths": {"app": ["gateway.py"]}}, "denied"),
            ({"scope_digest": "3" * 64}, "denied"),
            ({"policy_digest": "4" * 64}, "denied"),
            ({"snapshot_digest": "5" * 64}, "stale"),
        ]:
            result = self.check(grant={**self.consumer, **changes})
            self.assertEqual(result["status"], status)
            self.assertNotIn("service", str(result))
        pin = dict(self.grant["repositories"][0], tree="f" * 40)
        self.assertEqual(
            self.check(grant={**self.consumer, "repositories": [pin]})["status"], "stale"
        )

    def test_integrity_is_not_approval(self):
        for changes in [
            {"evidence_digest": "1" * 64},
            {"blob": "2" * 40},
            {"end": 9876},
            {"start": True},
            {"subject": "../x"},
            {"kind": "rule"},
            {"origin": "generated"},
            {"path": "../a"},
            {"approved": True},
        ]:
            forged = copy.deepcopy(self.artifact)
            fact = forged["facts"][0]
            fact.update(changes)
            fact["id"] = identity(fact, "id")
            forged["digest"] = identity(forged)
            result = self.check(
                canonical(forged), {**self.consumer, "snapshot_digest": forged["digest"]}
            )
            self.assertNotEqual(result["status"], "verified")
        clone = self.base / "other"
        build_history(clone, "south")
        self.roots = {"app": clone}
        self.assertNotEqual(self.check()["status"], "verified")

    def test_refusals(self):
        record = canonical(self.artifact)
        for raw in [
            record[:-1],
            b"x" * 1048577,
            b'{"schema":"other",' + record[1:],
            record.replace(b'"omissions":0', b'"omissions":0.0'),
            record.replace(b'"subject":"fetch"', b'"subject":"fetch2"'),
        ]:
            self.assertEqual(self.check(raw)["status"], "invalid")
        unsupported = dict(self.artifact, schema="sensei.knowledge/2")
        self.assertEqual(self.check(canonical(unsupported))["status"], "incompatible")
        for changes in (
            {"subject": "ghp_" + "a" * 30},
            {"path": ".hidden/notes.txt"},
            {"path": "transport.py"},
        ):
            with self.assertRaises(SnapshotError):
                create_snapshot(
                    grant=self.grant, roots=self.roots, facts=[dict(self.claim, **changes)]
                )

    def test_missing_coverage_and_stale_tree(self):
        partial = create_snapshot(grant=self.grant, roots=self.roots, facts=[], omissions=1)
        self.assertEqual(
            self.check(canonical(partial), {**self.consumer, "snapshot_digest": partial["digest"]})[
                "status"
            ],
            "incomplete",
        )
        stale = copy.deepcopy(self.grant)
        stale["repositories"][0]["tree"] = (
            _git(self.root, "rev-parse", "HEAD~1^{tree}").decode().strip()
        )
        with self.assertRaises(SnapshotError):
            create_snapshot(grant=stale, roots=self.roots, facts=[self.claim])

    def test_malformed_object_size_is_stale_for_create_and_verify(self):
        from sensei_core.artifacts import source

        native_git = source._git
        for bad_size in (b"", b"not a size\n"):

            def read_git(root, *args, size_output=bad_size):
                if args[:2] == ("cat-file", "-s"):
                    return size_output
                return native_git(root, *args)

            with self.subTest(size=bad_size), patch.object(source, "_git", side_effect=read_git):
                self.assertEqual(self.check(), {"status": "stale"})
                with self.assertRaisesRegex(SnapshotError, "^stale$"):
                    create_snapshot(grant=self.grant, roots=self.roots, facts=[self.claim])

    @unittest.skipUnless(os.name == "posix", "descriptor-based reads")
    def test_snapshot_read_refuses_same_size_rewrite(self):
        from sensei_core.artifacts import storage

        artifact = self.base / "artifact.json"
        artifact.write_bytes(b'{"a":1}')
        fstat = os.fstat
        changed = False

        def read_stat(fd):
            nonlocal changed
            before = fstat(fd)
            if not changed:
                changed = True
                artifact.write_bytes(b'{"a":2}')
                earlier = before.st_mtime_ns - 2_000_000_000
                os.utime(artifact, ns=(before.st_atime_ns, earlier))
            return before

        with storage.directory_fd(self.base, private=False) as directory:
            with (
                patch.object(storage.os, "fstat", side_effect=read_stat),
                self.assertRaisesRegex(SnapshotError, "^invalid$"),
            ):
                storage.read_at(directory, artifact.name)
            self.assertEqual(storage.read_at(directory, artifact.name), b'{"a":2}')
        self.assertTrue(changed)

    @unittest.skipUnless(os.name == "posix", "private permissions")
    def test_unsafe_paths_and_conflict(self):
        out = self.base / "exports"
        out.mkdir(mode=0o700)
        alias = self.base / "alias"
        alias.symlink_to(out, target_is_directory=True)
        with self.assertRaises(SnapshotError):
            export_snapshot(alias, self.artifact, grant=self.consumer, roots=self.roots)
        dest = out / self.artifact["digest"]
        dest.write_bytes(b"do not overwrite")
        with self.assertRaises(SnapshotError):
            export_snapshot(out, self.artifact, grant=self.consumer, roots=self.roots)
        self.assertEqual(dest.read_bytes(), b"do not overwrite")
        self.assertEqual(list(out.iterdir()), [dest])

    @unittest.skipUnless(os.name == "posix", "private permissions")
    def test_publication_keeps_the_primary_conflict_if_cleanup_finds_no_temp(self):
        from sensei_core.artifacts.storage import publish

        out = self.base / "cleanup"
        out.mkdir(mode=0o700)
        target = out / "existing"
        target.write_bytes(b"retained artifact")
        target.chmod(0o600)
        unlink = os.unlink

        def already_removed(path, *, dir_fd):
            unlink(path, dir_fd=dir_fd)
            raise FileNotFoundError

        with (
            patch("sensei_core.artifacts.storage.os.unlink", side_effect=already_removed),
            self.assertRaisesRegex(SnapshotError, "^invalid$"),
        ):
            publish(out, target.name, b"different artifact")
        self.assertEqual(list(out.iterdir()), [target])
        self.assertEqual(target.read_bytes(), b"retained artifact")

    @unittest.skipUnless(os.name == "posix", "private permissions")
    def test_publication_does_not_clean_an_unowned_temp_on_open_failure(self):
        from sensei_core.artifacts.storage import publish

        out = self.base / "open-denied"
        out.mkdir(mode=0o700)
        marker = out / (".publish-" + "a" * 32)
        marker.write_bytes(b"retained marker")
        with (
            patch("sensei_core.artifacts.storage.secrets.token_hex", return_value="a" * 32),
            self.assertRaisesRegex(SnapshotError, "^denied$"),
        ):
            publish(out, "unused", b"new candidate")
        self.assertEqual(list(out.iterdir()), [marker])
        self.assertEqual(marker.read_bytes(), b"retained marker")

    def test_cli_partial_export_has_verifiable_bytes_but_nonzero_completion(self):
        import json
        from contextlib import redirect_stdout
        from io import StringIO

        from sensei_core.cli import main

        access = self.base / "partial-grant.json"
        roots = self.base / "partial-roots.json"
        access.write_bytes(canonical(self.grant))
        roots.write_bytes(canonical({"app": str(self.root)}))
        out = self.base / "partial-export"
        out.mkdir(mode=0o700)

        def invoke(*args):
            stream = StringIO()
            with redirect_stdout(stream):
                code = main(["knowledge", *map(str, args), "--grant", str(access),
                             "--roots", str(roots), "--json"])
            self.assertEqual(code, 1)
            result = json.loads(stream.getvalue())
            self.assertEqual(result["status"], "incomplete")
            return result

        exported = invoke("export", "--directory", out)
        self.assertGreater(exported["omissions"], 0)
        snapshot, envelope = out / exported["digest"], out / exported["envelope"]
        self.assertTrue(snapshot.is_file())
        self.assertTrue(envelope.is_file())
        access.write_bytes(canonical({**self.grant, "snapshot_digest": exported["digest"]}))
        verified = invoke("verify", "--snapshot", snapshot, "--envelope", envelope)
        self.assertEqual(verified["digest"], exported["digest"])

    def test_bound_f2_reference_and_cache_eviction(self):
        import json
        from contextlib import redirect_stdout
        from io import StringIO

        from sensei_core.cli import main
        from sensei_core.knowledge.index import prune

        def invoke(*argv, expected=0):
            stream = StringIO()
            with redirect_stdout(stream):
                rc = main(
                    ["knowledge", *map(str, argv), "--grant", access, "--roots", roots, "--json"]
                )
            self.assertEqual(rc, expected, stream.getvalue())
            self.assertNotIn("transport.py", stream.getvalue())
            return json.loads(stream.getvalue())

        access = str(self.base / "grant.json")
        roots = str(self.base / "roots.json")
        Path(roots).write_bytes(canonical({"app": str(self.root)}))
        grant = {**self.grant, "paths": {"app": ["transport.py"]}}
        Path(access).write_bytes(canonical(grant))
        out, cache = self.base / "handoff", self.base / "cache"
        out.mkdir(mode=0o700)
        receipt = self.base / "native.sqlite"
        receipt.write_bytes(b"native-authority")
        before = receipt.stat()
        args = ["export", "--directory", out]
        offline = invoke(*args)
        self.assertFalse(cache.exists())
        invoke(*args, "--cache-parent", cache, expected=1)
        args += ["--cache-parent", cache, "--trust-domain", "session"]
        cold, warm = invoke(*args), invoke(*args)
        self.assertEqual(offline, cold)
        self.assertEqual(cold["status"], "exported")
        self.assertEqual(cold["cached_graphs"], 0)
        self.assertEqual({**cold, "cached_graphs": 1}, warm)
        self.assertEqual(len(list(out.iterdir())), 2)
        self.assertTrue(list(cache.rglob("index.json")))
        prune(cache_parent=cache, apply=True, remove_all=True)
        self.assertFalse(list(cache.rglob("index.json")))
        expected = dict(grant, snapshot_digest=cold["digest"])
        Path(access).write_bytes(canonical(expected))
        ref = out / cold["envelope"]
        verify = ["verify", "--snapshot", out / cold["digest"], "--envelope", ref]
        self.assertEqual(invoke(*verify)["status"], "verified")
        self.assertFalse(list(cache.rglob("index.json")))
        Path(access).write_bytes(canonical(dict(expected, paths={"app": []})))
        self.assertEqual(invoke(*verify, expected=1)["status"], "denied")
        Path(access).write_bytes(canonical(expected))
        reference = json.loads(ref.read_bytes())
        reference["policy"]["digest"] = "f" * 64
        reference["identity"] = identity(reference, "identity")
        wrong = self.base / "swapped"
        wrong.write_bytes(canonical(reference))
        self.assertEqual(invoke(*verify[:-1], wrong, expected=1)["status"], "invalid")
        self.assertEqual(receipt.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(receipt.read_bytes(), b"native-authority")

    def test_partial_projection_and_invalidated_graph(self):
        from dataclasses import asdict, replace

        from sensei_core.artifacts.projection import envelope_for, project_graphs, verify_exchange
        from sensei_core.knowledge import build_graph
        from sensei_core.knowledge._records import digest

        pin = self.grant["repositories"][0]
        graph = build_graph(
            self.root, commit=pin["commit"], tree=pin["tree"], paths=self.grant["paths"]["app"]
        )

        def project(value):
            return project_graphs({"app": value}, grant=self.grant, roots=self.roots)

        incomplete = project(graph)
        self.assertGreater(incomplete["omissions"], 0)
        consumer = {**self.grant, "snapshot_digest": incomplete["digest"]}
        result = verify_exchange(
            canonical(envelope_for(incomplete)),
            canonical(incomplete),
            grant=consumer,
            roots=self.roots,
        )
        self.assertEqual(result["status"], "incomplete")
        with self.assertRaises(SnapshotError):
            project(replace(graph, gaps=()))
        old = replace(graph, identity="", snapshot=replace(graph.snapshot, resolution_version=1))
        with self.assertRaisesRegex(SnapshotError, "incompatible"):
            project(replace(old, identity=digest(asdict(old))))
        bad = replace(
            graph,
            identity="",
            files=tuple(replace(f, evidence_digest="7" * 64) for f in graph.files),
        )
        with self.assertRaisesRegex(SnapshotError, "stale"):
            project(replace(bad, identity=digest(asdict(bad))))


    def test_silent_missing_graph_file_marks_projection_incomplete(self):
        from dataclasses import asdict, replace

        from sensei_core.artifacts.projection import project_graphs
        from sensei_core.knowledge import build_graph
        from sensei_core.knowledge._records import digest

        paths = ["policy.txt", "transport.py"]
        grant = {**self.grant, "paths": {"app": paths}}
        pin = grant["repositories"][0]

        def build(selected):
            return build_graph(self.root, commit=pin["commit"], tree=pin["tree"], paths=selected)

        def project(graph):
            return project_graphs({"app": graph}, grant=grant, roots=self.roots)

        full = build(paths)
        self.assertEqual(project(full)["coverage"], "complete")
        with self.assertRaisesRegex(SnapshotError, "^denied$"):
            project(build(["transport.py"]))

        # Retain the admitted scope and recompute identity after dropping a file.
        trimmed = replace(
            full, identity="", files=tuple(f for f in full.files if f.path == "transport.py")
        )
        record = project(replace(trimmed, identity=digest(asdict(trimmed))))
        self.assertEqual(record["omissions"], 1)
        self.assertEqual(record["coverage"], "incomplete")
        self.assertEqual({fact["path"] for fact in record["facts"]}, {"transport.py"})
        consumer = {**grant, "snapshot_digest": record["digest"]}
        self.assertEqual(self.check(canonical(record), consumer)["status"], "incomplete")
