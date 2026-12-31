"""Offline interchange with independently authorized readers."""

import copy
import hashlib
import os
import tempfile
import unittest
from pathlib import Path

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
