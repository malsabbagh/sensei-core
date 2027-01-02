"""G1 shared projection canonical baseline, atomic export, and fail-closed loader tests."""

import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from evaluation.snapshots.compare import (
    BASELINE_SCHEMA,
    EXPORT_SCHEMA,
    RAW_POLICY_DIGEST,
    RAW_POLICY_TEXT,
    READERS,
    SharedProjectionExportError,
    _git,
    baseline_digest,
    canonical_baseline,
    export_shared_projection,
    fixture,
    load_shared_projection_export,
)
from sensei_core.artifacts import verify_snapshot
from sensei_core.artifacts.wire import canonical
from sensei_core.knowledge import index as store

EXPECTED_SINGLE_POLICY_DIGEST = "27896eda4cd204474a5b5c820ed6f692c1cb42af403b69e17dad71fa1324148d"
EXPECTED_RAW_POLICY_DIGEST = "7389545c987ee07c1bad5e68e5a611f698df811c4acbe4df46443e57f600535c"
_PROBES = Path(__file__).resolve().parents[1] / "evaluation" / "snapshots"


def _mock_readers():
    return {name: verify_snapshot for name in sorted(READERS)}


def _resign_manifest(export_dir, manifest):
    files = {}
    for rel in sorted(manifest["files"]):
        files[rel] = hashlib.sha256((export_dir / rel).read_bytes()).hexdigest()
    updated = {**manifest, "files": files}
    (export_dir / "manifest.json").write_bytes(canonical(updated) + b"\n")
    return updated


class SharedProjectionExportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="sensei-g1-export-test-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()

    def test_canonical_baseline_policy_digest_matches_shared_vector(self):
        baseline = canonical_baseline([{"id": "app"}])
        self.assertEqual(baseline["schema"], BASELINE_SCHEMA)
        self.assertEqual(baseline["project_id"], "sensei-shared-projection")
        self.assertEqual(baseline["revision"], "shared-v1")
        self.assertEqual(baseline["approved_by"], "Architecture Board")
        self.assertEqual(baseline_digest(baseline), EXPECTED_SINGLE_POLICY_DIGEST)
        self.assertEqual(RAW_POLICY_DIGEST, EXPECTED_RAW_POLICY_DIGEST)
        self.assertEqual(
            hashlib.sha256(RAW_POLICY_TEXT.encode()).hexdigest(),
            EXPECTED_RAW_POLICY_DIGEST,
        )

        # Backwards-compatible 4-tuple return binds canonical baseline digest, not raw text hash.
        rec, grant, roots, graphs = fixture(self.base / "compat", single_repository=True)
        self.assertEqual(grant["policy_digest"], EXPECTED_SINGLE_POLICY_DIGEST)
        self.assertEqual(rec["policy_digest"], EXPECTED_SINGLE_POLICY_DIGEST)
        self.assertNotEqual(grant["policy_digest"], EXPECTED_RAW_POLICY_DIGEST)
        self.assertEqual(set(roots), {"app"})
        self.assertEqual(set(graphs), {"app"})

        # Mixed-policy check: raw policy.txt hash is rejected by verify_snapshot.
        raw_policy_grant = {**grant, "policy_digest": EXPECTED_RAW_POLICY_DIGEST}
        self.assertEqual(
            verify_snapshot(canonical(rec), grant=raw_policy_grant, roots=roots)["status"],
            "denied",
        )

        # Optional 5-tuple return exposes canonical baseline directly.
        _, _, _, _, exposed = fixture(
            self.base / "with-baseline", single_repository=True, include_baseline=True
        )
        self.assertEqual(exposed, baseline)

    def test_export_survives_producer_exit_and_loads_without_reextraction(self):
        export_dir = self.base / "shared-export"
        report = export_shared_projection(
            export_dir,
            reader_verifiers=_mock_readers(),
            require_installed=True,
        )
        self.assertTrue(report["passed"])
        self.assertEqual(report["extractions"], 1)
        self.assertEqual(report["policy_digest"], EXPECTED_SINGLE_POLICY_DIGEST)
        self.assertEqual(report["raw_policy_digest"], EXPECTED_RAW_POLICY_DIGEST)

        # Verify expected files and no host path leakage in any exported metadata file.
        for name in (
            "manifest.json",
            "baseline.json",
            "snapshot.json",
            "grant.json",
            "projection.json",
            "roots.json",
        ):
            path = export_dir / name
            self.assertTrue(path.is_file(), name)
            self.assertNotIn(str(self.base).encode("utf-8"), path.read_bytes())

        manifest = json.loads((export_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], EXPORT_SCHEMA)
        self.assertEqual(manifest["policy_digest"], EXPECTED_SINGLE_POLICY_DIGEST)
        self.assertEqual(manifest["raw_policy_digest"], EXPECTED_RAW_POLICY_DIGEST)
        self.assertEqual(manifest["repos_relpath"], "repos")
        self.assertEqual(
            json.loads((export_dir / "roots.json").read_text(encoding="utf-8")),
            {"app": "repos/app"},
        )
        # No disposable cache directory inside exported bundle.
        self.assertFalse(list(export_dir.rglob("index.json")))

        # Move export to a completely fresh location to prove host-path independence.
        relocated = self.base / "relocated-export"
        shutil.move(str(export_dir), str(relocated))

        # Second step MUST NOT re-extract.
        with patch.object(store, "_build", side_effect=AssertionError("re-extracted")):
            loaded = load_shared_projection_export(relocated)

        self.assertEqual(loaded["manifest"]["snapshot_digest"], report["snapshot_digest"])
        self.assertEqual(loaded["manifest"]["policy_digest"], EXPECTED_SINGLE_POLICY_DIGEST)
        self.assertEqual(loaded["projection"]["extractions"], 1)
        self.assertEqual(loaded["projection"]["evidence"], "installed_offline")
        self.assertEqual(loaded["verification"]["status"], "verified")
        self.assertEqual(loaded["snapshot_bytes"], canonical(loaded["snapshot"]))

    def test_loader_fails_closed_on_isolated_policy_grant_git_snapshot_and_symlink_mutations(self):
        clean = self.base / "clean-export"
        export_shared_projection(clean, reader_verifiers=_mock_readers(), require_installed=True)

        def clone_export(label):
            dst = self.base / f"case-{label}"
            shutil.copytree(clean, dst)
            return dst

        # 1a. Changing only policy file without updating manifest fails on file digest.
        d = clone_export("policy-raw-tamper")
        b = json.loads((d / "baseline.json").read_text(encoding="utf-8"))
        b["revision"] = "shared-v2"
        (d / "baseline.json").write_bytes(canonical(b) + b"\n")
        with self.assertRaisesRegex(SharedProjectionExportError, "^export_file_digest_mismatch$"):
            load_shared_projection_export(d)

        # 1b. Changing only policy file AND updating manifest file digest fails on policy digest.
        d = clone_export("policy-manifest-tamper")
        b = json.loads((d / "baseline.json").read_text(encoding="utf-8"))
        b["revision"] = "shared-v2"
        (d / "baseline.json").write_bytes(canonical(b) + b"\n")
        _resign_manifest(d, json.loads((d / "manifest.json").read_text(encoding="utf-8")))
        with self.assertRaisesRegex(SharedProjectionExportError, "^export_policy_digest_mismatch$"):
            load_shared_projection_export(d)

        # 2. Mixed-policy test: substituting raw policy.txt digest as policy_digest fails explicitly.
        d = clone_export("mixed-policy")
        manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
        grant = json.loads((d / "grant.json").read_text(encoding="utf-8"))
        grant["policy_digest"] = EXPECTED_RAW_POLICY_DIGEST
        (d / "grant.json").write_bytes(canonical(grant) + b"\n")
        manifest["policy_digest"] = EXPECTED_RAW_POLICY_DIGEST
        _resign_manifest(d, manifest)
        with self.assertRaisesRegex(SharedProjectionExportError, "^mixed_policy_digest$"):
            load_shared_projection_export(d)

        # 3. Changing only grant (revoked path + re-signed file hash) fails closed.
        d = clone_export("grant-change")
        grant = json.loads((d / "grant.json").read_text(encoding="utf-8"))
        grant["paths"]["app"] = ["client.py"]
        (d / "grant.json").write_bytes(canonical(grant) + b"\n")
        _resign_manifest(d, json.loads((d / "manifest.json").read_text(encoding="utf-8")))
        with self.assertRaisesRegex(SharedProjectionExportError, "^export_scope_digest_mismatch$"):
            load_shared_projection_export(d)

        # 4a. Changing only Git working tree (dirty file) fails closed.
        d = clone_export("git-dirty")
        (d / "repos" / "app" / "service.py").write_text("# tampered\n", encoding="utf-8")
        with self.assertRaisesRegex(SharedProjectionExportError, "^export_git_tree_dirty$"):
            load_shared_projection_export(d)

        # 4b. Changing only Git commit (new commit on HEAD) fails closed.
        d = clone_export("git-new-commit")
        repo = d / "repos" / "app"
        (repo / "service.py").write_text("def fetch():\n    return 99\n", encoding="utf-8")
        _git(repo, "add", "--", "service.py")
        _git(repo, "commit", "-q", "-m", "Tampered commit")
        with self.assertRaisesRegex(SharedProjectionExportError, "^export_git_commit_mismatch$"):
            load_shared_projection_export(d)

        # 5a. Changing only snapshot (tampered bytes) fails closed.
        d = clone_export("snapshot-tamper")
        raw_snap = (d / "snapshot.json").read_bytes()
        (d / "snapshot.json").write_bytes(raw_snap.replace(b'"target":', b'"unknown":', 1))
        with self.assertRaisesRegex(SharedProjectionExportError, "^export_file_digest_mismatch$"):
            load_shared_projection_export(d)

        # 5b. Changing snapshot with updated file digest still fails verification.
        d = clone_export("snapshot-resigned-tamper")
        raw_snap = (d / "snapshot.json").read_bytes()
        (d / "snapshot.json").write_bytes(raw_snap.replace(b'"target":', b'"unknown":', 1))
        _resign_manifest(d, json.loads((d / "manifest.json").read_text(encoding="utf-8")))
        with self.assertRaisesRegex(SharedProjectionExportError, "^export_snapshot_unverified$"):
            load_shared_projection_export(d)

        # 5c. Non-canonical snapshot (trailing newline) fails closed.
        d = clone_export("snapshot-noncanonical")
        (d / "snapshot.json").write_bytes((d / "snapshot.json").read_bytes() + b"\n")
        _resign_manifest(d, json.loads((d / "manifest.json").read_text(encoding="utf-8")))
        with self.assertRaisesRegex(SharedProjectionExportError, "^export_snapshot_noncanonical$"):
            load_shared_projection_export(d)

        # 6. Symlink escape in roots fails closed.
        d = clone_export("symlink-escape")
        outside = self.base / "outside-repo"
        shutil.copytree(d / "repos" / "app", outside)
        shutil.rmtree(d / "repos" / "app")
        (d / "repos" / "app").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(SharedProjectionExportError, "^unsafe_export_root$"):
            load_shared_projection_export(d)

        # 7. Path traversal in roots.json fails closed.
        d = clone_export("root-traversal")
        (d / "roots.json").write_bytes(canonical({"app": "../outside-repo"}) + b"\n")
        _resign_manifest(d, json.loads((d / "manifest.json").read_text(encoding="utf-8")))
        with self.assertRaisesRegex(SharedProjectionExportError, "^unsafe_export_root$"):
            load_shared_projection_export(d)

        # 8. Missing material fails closed.
        d = clone_export("missing-snapshot")
        (d / "snapshot.json").unlink()
        with self.assertRaisesRegex(SharedProjectionExportError, "^missing_export_file$"):
            load_shared_projection_export(d)

    def test_atomic_export_refuses_non_empty_dir_and_leaves_no_partial_files_on_failure(self):
        occupied = self.base / "occupied"
        occupied.mkdir()
        sentinel = occupied / "keep.txt"
        sentinel.write_text("existing-data", encoding="utf-8")
        with self.assertRaisesRegex(SharedProjectionExportError, "^export_dir_not_empty$"):
            export_shared_projection(occupied, reader_verifiers=_mock_readers())
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "existing-data")
        self.assertEqual(list(occupied.iterdir()), [sentinel])

        # Failing reader must NOT create target or leave staging directories behind.
        failed_parent = self.base / "failed-parent"
        failed_parent.mkdir()
        failed_target = failed_parent / "export"
        bad_readers = _mock_readers() | {"qa-sensei": lambda *_a, **_kw: {"status": "denied"}}
        with self.assertRaisesRegex(SharedProjectionExportError, "^shared_projection_readers_failed$"):
            export_shared_projection(failed_target, reader_verifiers=bad_readers)
        self.assertFalse(failed_target.exists())
        self.assertEqual(list(failed_parent.iterdir()), [])

        # Existing empty directory is atomically replaced on success.
        empty_target = self.base / "empty-target"
        empty_target.mkdir()
        report = export_shared_projection(empty_target, reader_verifiers=_mock_readers())
        self.assertTrue(report["passed"])
        self.assertTrue((empty_target / "manifest.json").is_file())

    def test_installed_cli_export_dir_fails_closed_when_non_empty(self):
        names = ("sensei-core", "code-sensei", "manager-sensei", "review-sensei", "qa-sensei")
        builds = {
            name: {"revision": "a" * 40, "version": "1.0", "sha256": "b" * 64}
            for name in names
        }
        pins = self.base / "builds.json"
        pins.write_text(json.dumps(builds), encoding="utf-8")
        occupied = self.base / "occupied-cli"
        occupied.mkdir()
        (occupied / "existing.txt").write_text("keep", encoding="utf-8")
        argv = [
            sys.executable,
            "-B",
            str(_PROBES / "installed.py"),
            "--builds",
            str(pins),
            "--export-dir",
            str(occupied),
        ]
        for name in names:
            argv.extend(("--wheel", f"{name}={os.devnull}"))
        env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
        outcome = subprocess.run(argv, cwd=self.base, env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(outcome.returncode, 1, outcome.stderr)
        self.assertEqual(
            json.loads(outcome.stdout),
            {"passed": False, "decision": "hold", "reason": "export_dir_not_empty"},
        )
        self.assertEqual((occupied / "existing.txt").read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
