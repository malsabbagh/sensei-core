"""Synthetic workspace v1 conformance and no-side-effects checks."""

import argparse
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from sensei_core.cli import Parser, main
from sensei_core.workspace import (
    add_cli,
    add_doctor_args,
    doctor_workspace,
    inspect_workspace,
    verify_checkpoint,
)

NOW = datetime(2026, 2, 1, 12, tzinfo=UTC)
FRESH = {"mode": "fresh_readback", "observed_at": NOW.isoformat()}
PRODUCT = "manager-sensei"
REPOSITORY = "synthetic:sample"
RUN = "demo-run"
SUBJECT = "a" * 64
IDENTITY = "b" * 64
STAGE = "initiative:story"
CHECKPOINT = "story.checkpoint.json"
BACKEND = {
    "kind": "local_private_fs",
    "durable_across_job_loss": False,
    "single_writer_fenced": True,
    "authoritative_eligible": True,
}
EXPORT = {
    "contract_version": "1.0.0",
    "workspace_id": "workspace-demo",
    "product": PRODUCT,
    "repository_id": REPOSITORY,
    "subject_ref": SUBJECT,
    "authority_mode": "native_authoritative",
    "writer_eligibility": "eligible_native_owner",
    "record_authority": "immutable_export",
    "contains_secrets": False,
    "contains_raw_prompt": False,
}


def namespace(run):
    suffix = hashlib.sha256(f"{REPOSITORY}\0{run}".encode()).hexdigest()[:12]
    return f"{run}--{suffix}"


def write(path, doc):
    path.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")


def inventory(root):
    items = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            items[relative] = ("link", os.readlink(path))
        elif path.is_dir():
            items[relative] = ("directory", path.stat().st_mode, path.stat().st_mtime_ns)
        else:
            info = path.stat()
            items[relative] = (
                info.st_size, info.st_mode, info.st_mtime_ns,
                hashlib.sha256(path.read_bytes()).hexdigest(),
            )
    return items


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name).resolve()
        self.root = self.base / "ws"
        self.ns = namespace(RUN)
        self.run = self.root / PRODUCT / "v1" / "runs" / self.ns
        for folder in ("checkpoints", "artifacts/sha256", "status"):
            (self.run / folder).mkdir(parents=True)
        self.root_record = {
            "schema": "sensei.workspace.root/1.0", "contract_version": "1.0.0",
            "layout_version": 1, "workspace_id": EXPORT["workspace_id"],
            "created_at": NOW.isoformat(), "authority_model": "per_product_native_owner",
            "storage_backend": BACKEND.copy(),
            "privacy_policy": {
                "shared_exports_redacted": True, "forbid_secrets": True, "forbid_raw_prompts": True,
                "allow_private_logs": False,
            },
            "retention_policy": {
                "keep_all_originals": True, "retain_unknown_effects": True,
                "retain_pending_operations": True, "retain_allowances": True, "min_retention_days": 30,
            },
        }
        self.manifest = {
            **EXPORT, "schema": "sensei.workspace.run-manifest/1.0", "layout_version": 1,
            "native_run_id": RUN, "run_namespace": self.ns, "admitted_revision": 1, "story_id": "S1",
            "freshness": FRESH.copy(), "storage_backend": BACKEND.copy(),
            "native_store": {
                "kind": "sqlite_v2", "locator": "checkpoints/native.sqlite",
                "native_schema_version": "sqlite_user_version:2", "identity_sha256": IDENTITY,
            },
            "schema_versions": {
                "checkpoint": "sensei.workspace.checkpoint/1.0",
                "event": "sensei.workspace.event/1.0",
                "artifact_ref": "sensei.workspace.artifact-ref/1.0",
            },
            "created_at": NOW.isoformat(), "updated_at": NOW.isoformat(),
        }
        self.receipt = self.artifact(b'{"synthetic_receipt":"completed"}')
        self.input = self.artifact(b'{"synthetic_input":"S1"}', classification="immutable_snapshot")
        self.checkpoint = {
            **EXPORT, "schema": "sensei.workspace.checkpoint/1.0", "run_id": RUN,
            "run_namespace": self.ns, "stage_id": STAGE, "story_id": "S1", "revision": 1,
            "input_refs": [self.input], "output_refs": [self.receipt],
            "native_operation_id": "demo-operation", "native_sequence": 2,
            "correlation_id": "demo-correlation", "execution_state": "completed",
            "effect_certainty": "confirmed", "acknowledgment_state": "acknowledged",
            "next_safe_action": "replay", "freshness": FRESH.copy(),
            "redacted_reason": "synthetic completion", "recorded_at": NOW.isoformat(),
        }
        self.native = self.run / "checkpoints" / "native.sqlite"
        self.native.write_bytes(b"synthetic-private-do-not-open")
        self.flush()

    def flush(self):
        write(self.root / "workspace.v1.json", self.root_record)
        write(self.run / "manifest.json", self.manifest)
        write(self.run / "checkpoints" / CHECKPOINT, self.checkpoint)

    def artifact(self, raw, *, classification="native_receipt_export", media="application/json"):
        digest = hashlib.sha256(raw).hexdigest()
        relative_path = f"artifacts/sha256/{digest}"
        (self.run / relative_path).write_bytes(raw)
        return {
            "schema": "sensei.workspace.artifact-ref/1.0", "sha256": digest, "bytes": len(raw),
            "media_type": media, "relative_path": relative_path, "kind": "synthetic",
            "producer": PRODUCT, "producer_run_id": RUN, "schema_version": "native/1.0",
            "subject_ref": SUBJECT, "classification": classification, "provenance": "fixture",
            "contains_secrets": False, "contains_raw_prompt": False,
        }

    def verify(self, **overrides):
        args = {
            "root": self.root, "product": PRODUCT, "run_namespace": self.ns,
            "checkpoint": CHECKPOINT, "stage_id": STAGE, "now": NOW,
        }
        return verify_checkpoint(**(args | overrides))

    def inspect(self, **overrides):
        args = {"root": self.root, "product": PRODUCT, "run_namespace": self.ns, "now": NOW}
        return inspect_workspace(**(args | overrides))

    def assert_outcome(self, report, status, reason, code):
        self.assertEqual((report["status"], report["reason"], report["exit_code"]),
                         (status, reason, code))
        self.assertIs(report["dispatch_authority"], False)

    def test_terminal_replay_and_cache_miss_leave_inputs_identical(self):
        # Python audit hooks are permanent within an interpreter.
        result = subprocess.run(
            [sys.executable, "-B", str(Path(__file__).resolve()), "WorkspaceTests._check_terminal_replay"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)

    def _check_terminal_replay(self):
        before = inventory(self.base)
        armed = False
        violations = []
        write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

        def audit(event, args):
            if not armed:
                return
            # The guarded reader needs no audited operations besides read-only opens.
            if event == "open":
                path, _, flags = args
                native = isinstance(path, (str, bytes, os.PathLike)) and "native.sqlite" in os.fsdecode(path)
                if not native and not flags & write_flags:
                    return
            violations.append(event)
            self.fail(f"Unexpected runtime activity: {event}")

        def guarded(operation, *args, **kwargs):
            nonlocal armed
            try:
                armed = True
                return operation(*args, **kwargs)
            finally:
                armed = False
                self.assertEqual(before, inventory(self.base))

        sys.addaudithook(audit)
        target = self.root / "workspace.v1.json"
        moved = self.root / "moved.json"
        for operation, event, args in (
            (os.rename, "os.rename", (target, moved)),
            (os.replace, "os.rename", (target, moved)),
            (os.unlink, "os.remove", (target,)),
            (os.chmod, "os.chmod", (target, 0o400)),
            (target.write_bytes, "open", (b"unexpected write",)),
            (self.native.read_bytes, "open", ()),
            (sys.audit, "sensei.test.unexpected_activity", ("sensei.test.unexpected_activity",)),
        ):
            with self.subTest(operation=operation.__name__):
                with self.assertRaisesRegex(AssertionError, f"Unexpected runtime activity: {event}"):
                    guarded(operation, *args)
                self.assertIn(event, violations)
                violations.clear()

        report = guarded(self.inspect)
        pins = {"native_identity": IDENTITY, "subject_ref": SUBJECT, "revision": 1}
        one = guarded(self.verify, **pins)
        two = guarded(self.verify, **pins)
        self.assertTrue(guarded(doctor_workspace, self.root)["secure_reader_available"])
        self.assertEqual(violations, [])
        self.assert_outcome(report, "verified", "run_manifest_verified", 0)
        self.assertEqual(report["cache"], "missing")
        self.assert_outcome(one, "verified", "terminal_export_verified", 0)
        self.assertEqual(one["next_step"], "native_replay_check")
        self.assertEqual(one["artifacts_verified"], 2)
        self.assertEqual(one, two)

    def test_absent_peers_and_standalone_doctor(self):
        report = inspect_workspace(self.root)
        self.assert_outcome(report, "verified", "workspace_manifest_verified", 0)
        self.assertEqual(report["peers"], {
            "manager-sensei": "present", "code-sensei": "absent",
            "review-sensei": "absent", "qa-sensei": "absent",
        })
        with patch.dict(os.environ, {}, clear=True):
            self.assert_outcome(inspect_workspace(), "verified", "workspace_not_configured", 0)
        with patch.dict(os.environ, {"SENSEI_DIR": ""}, clear=True):
            self.assertNotIn("inspection", doctor_workspace())

    def test_unknown_effect_keeps_original_operation_even_with_evidence_loss(self):
        self.checkpoint.update(
            execution_state="running", acknowledgment_state="dispatched_unacknowledged",
            effect_certainty="pending", next_safe_action="reconcile",
        )
        self.flush()
        self.assertEqual(self.verify()["evidence_status"], "verified")
        target = self.run / self.receipt["relative_path"]
        target.write_bytes(b"x" * self.receipt["bytes"])
        corrupt = self.verify()
        self.assert_outcome(corrupt, "unknown_effect", "original_effect_unconfirmed", 7)
        self.assertEqual(corrupt["evidence_status"], "invalid")
        self.assertEqual(corrupt["evidence_issue"], "artifact_digest_mismatch")
        target.unlink()
        before = inventory(self.base)
        report = self.verify()
        self.assert_outcome(report, "unknown_effect", "original_effect_unconfirmed", 7)
        self.assertEqual(report["evidence_status"], "missing_evidence")
        self.assertEqual(report["evidence_issue"], "artifact_missing")
        self.assertEqual(report["next_step"], "native_reconcile")
        self.assertIs(report["original_operation_recorded"], True)
        self.assertNotIn("demo-operation", json.dumps(report))
        self.assertEqual(inventory(self.base), before)

    def test_unknown_export_cannot_command_resume(self):
        self.checkpoint.update(acknowledgment_state="unknown", next_safe_action="resume")
        self.flush()
        report = self.verify()
        self.assert_outcome(report, "unknown_effect", "original_effect_unconfirmed", 7)
        self.assertIs(report["unsafe_export_action"], True)
        self.assertEqual(report["next_step"], "native_reconcile")

    def test_staged_and_terminal_outputs_must_be_immutable(self):
        self.checkpoint.update(acknowledgment_state="receipt_staged", next_safe_action="hold")
        self.flush()
        self.assert_outcome(self.verify(), "incomplete", "native_stage_unsettled", 5)
        self.receipt["classification"] = "derived_view"
        self.flush()
        self.assert_outcome(self.verify(), "missing_evidence", "required_output_missing", 6)

    def test_derived_ref_requires_trusted_producer_and_current_subject(self):
        derived = self.artifact(b'{"derived":"synthetic"}', classification="derived_view")
        derived.update(producer="code-sensei", producer_run_id="foreign-run", subject_ref="d" * 64)
        self.checkpoint["input_refs"].append(derived)
        self.flush()
        self.assert_outcome(self.verify(), "invalid", "untrusted_artifact_producer", 8)

        trusted = (("code-sensei", "foreign-run"),)
        self.assert_outcome(self.verify(trusted_producers=trusted), "stale", "artifact_subject_changed", 3)
        derived["subject_ref"] = SUBJECT
        self.flush()
        self.assert_outcome(self.verify(trusted_producers=trusted), "verified", "terminal_export_verified", 0)

    def test_missing_derived_blob_is_excluded_from_verified_output_evidence(self):
        derived = self.artifact(b'{"derived":"synthetic"}', classification="derived_view")
        (self.run / derived["relative_path"]).unlink()
        self.checkpoint["output_refs"].append(derived)
        self.flush()
        report = self.verify()
        self.assert_outcome(report, "verified", "terminal_export_verified", 0)
        self.assertEqual(report["artifacts_verified"], 2)

        self.checkpoint["output_refs"] = [derived]
        self.flush()
        report = self.verify()
        self.assert_outcome(report, "missing_evidence", "required_output_missing", 6)
        self.assertEqual(report["artifacts_verified"], 1)

    def test_freshness_subject_revision_and_independent_identity(self):
        self.assert_outcome(self.verify(revision=2), "stale", "stage_revision_changed", 3)
        self.assert_outcome(self.verify(subject_ref="d" * 64), "stale", "subject_changed", 3)
        self.assert_outcome(self.verify(native_identity="d" * 64), "invalid", "source_identity_mismatch", 8)
        self.assert_outcome(self.verify(stage_id="wrong"), "invalid", "stage_identity_mismatch", 8)
        self.manifest["freshness"]["mode"] = "offline_archive"
        self.flush()
        self.assert_outcome(self.verify(), "stale", "export_not_fresh", 3)
        self.assert_outcome(self.inspect(), "stale", "export_not_fresh", 3)
        self.manifest["freshness"] = FRESH.copy()
        self.checkpoint["freshness"]["observed_at"] = "2026-01-01T12:00:00Z"
        self.flush()
        self.assert_outcome(self.verify(), "stale", "export_not_fresh", 3)

    def test_conflicting_workspace_identity(self):
        self.checkpoint["workspace_id"] = "different"
        self.flush()
        self.assert_outcome(self.verify(), "invalid", "checkpoint_source_mismatch", 8)
        self.manifest["repository_id"] = "synthetic:different"
        self.flush()
        self.assert_outcome(self.verify(), "invalid", "run_namespace_collision", 8)

    def test_required_manifests_and_checkpoint(self):
        target = self.run / "manifest.json"
        target.unlink()
        self.assert_outcome(self.inspect(), "missing_evidence", "run_manifest_missing", 6)
        self.assert_outcome(self.verify(), "missing_evidence", "run_manifest_missing", 6)
        self.flush()
        (self.run / "checkpoints" / CHECKPOINT).unlink()
        self.assert_outcome(self.verify(), "missing_evidence", "checkpoint_missing", 6)
        (self.root / "workspace.v1.json").unlink()
        self.assert_outcome(self.inspect(), "missing_evidence", "workspace_manifest_missing", 6)

    def test_redacted_refusals_for_path_and_links(self):
        outside = self.base / "PRIVATE-marker"
        outside.symlink_to(self.root, target_is_directory=True)
        report = self.inspect(root=outside)
        self.assert_outcome(report, "invalid", "unsafe_workspace_path", 8)
        self.assertNotIn(outside.name, json.dumps(report))
        self.assert_outcome(self.verify(checkpoint="../secret"), "invalid", "unsafe_checkpoint_path", 8)
        report = self.inspect(run_namespace="../bad")
        self.assert_outcome(report, "invalid", "invalid_run_namespace", 8)
        target = self.run / self.receipt["relative_path"]
        moved = self.base / "receipt-copy"
        target.rename(moved)
        target.symlink_to(moved)
        self.assert_outcome(self.verify(), "invalid", "unsafe_workspace_path", 8)
        self.receipt["relative_path"] = "../PRIVATE-marker"
        self.flush()
        report = self.verify()
        self.assert_outcome(report, "invalid", "unsafe_artifact_path", 8)
        self.assertNotIn(outside.name, json.dumps(report))

    def test_artifact_corruption_and_media(self):
        target = self.run / self.receipt["relative_path"]
        target.write_bytes(b"x" * self.receipt["bytes"])
        self.assert_outcome(self.verify(), "invalid", "artifact_digest_mismatch", 8)
        target.write_bytes(b"x")
        self.assert_outcome(self.verify(), "invalid", "artifact_size_mismatch", 8)
        target.unlink()
        self.assert_outcome(self.verify(), "missing_evidence", "artifact_missing", 6)
        self.checkpoint["output_refs"] = [self.artifact(b"not-json")]
        self.flush()
        self.assert_outcome(self.verify(), "invalid", "artifact_media_type_mismatch", 8)

    def test_binary_media_holds_and_declared_text_requires_utf8(self):
        cases = (
            ("application/octet-stream", b"opaque bytes", "unsupported",
             "artifact_media_type_unsupported", 4),
            ("application/zip", b"placeholder", "unsupported",
             "artifact_media_type_unsupported", 4),
            ("text/plain", b"invalid \xff", "invalid", "artifact_media_type_mismatch", 8),
            ("text/plain", b"binary \0", "invalid", "artifact_media_type_mismatch", 8),
            ("text/plain", "résumé".encode(), "verified", "terminal_export_verified", 0),
            ("application/vnd.example+json", b'{"fixture":"ok"}', "verified",
             "terminal_export_verified", 0),
        )
        for media, raw, status, reason, code in cases:
            with self.subTest(media=media, reason=reason):
                self.checkpoint["output_refs"] = [self.artifact(raw, media=media)]
                self.flush()
                self.assert_outcome(self.verify(), status, reason, code)

    def test_portable_workspace_basenames(self):
        from sensei_core.workspace import _v1

        _v1.validate_checkpoint_filename("a" * 239 + ".checkpoint.json")
        for name in ("a" * 240 + ".checkpoint.json", "Con.checkpoint.json",
                     "AUX.notes.checkpoint.json", "lpt9.checkpoint.json", "a..checkpoint.json"):
            with self.subTest(name=name):
                self.assert_outcome(self.verify(checkpoint=name), "invalid", "unsafe_checkpoint_path", 8)
        for name in ("--" + "1" * 12, "cOm1.fixture--" + "1" * 12):
            self.assert_outcome(self.inspect(run_namespace=name), "invalid", "invalid_run_namespace", 8)
        _v1.validate_namespace("ordinary--name--" + "1" * 12)

    def test_read_checks_the_named_entry_again_before_opening_a_stream(self):
        from sensei_core.workspace import _read

        if not _read.supported():
            self.skipTest("descriptor-based reads unavailable")
        target = self.run / self.receipt["relative_path"]
        replacement = (self.run / self.input["relative_path"]).stat()
        parent = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent)
        real_open, real_stat = os.open, os.stat
        opened = rechecked = False

        def open_entry(path, *args, **kwargs):
            nonlocal opened
            fd = real_open(path, *args, **kwargs)
            if path == target.name and kwargs.get("dir_fd") == parent:
                opened = True
            return fd

        def stat_entry(path, *args, **kwargs):
            nonlocal rechecked
            if opened and path == target.name and kwargs.get("dir_fd") == parent:
                rechecked = True
                return replacement
            return real_stat(path, *args, **kwargs)

        with (
            patch.object(_read.os, "open", side_effect=open_entry),
            patch.object(_read.os, "stat", side_effect=stat_entry),
            patch.object(_read.os, "fdopen", wraps=os.fdopen) as stream,
            self.assertRaises(_read.Refusal) as refusal,
        ):
            _read.read_file(parent, target.name, missing="artifact_missing")
        self.assertTrue(rechecked, "named entry was not rechecked after descriptor open")
        self.assertEqual(refusal.exception.status, "incomplete")
        self.assertEqual(refusal.exception.reason, "evidence_changed_during_read")
        stream.assert_not_called()

    def test_disappearance_after_the_initial_stat_is_changed_evidence(self):
        from sensei_core.workspace import _read

        target = self.run / self.receipt["relative_path"]
        parent = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent)
        with (
            patch.object(_read.os, "open", side_effect=FileNotFoundError),
            self.assertRaises(_read.Refusal) as refusal,
        ):
            _read.read_file(parent, target.name, missing="artifact_missing")
        self.assertEqual(refusal.exception.status, "incomplete")
        self.assertEqual(refusal.exception.reason, "evidence_changed_during_read")

    def test_producer_run_pair_must_be_bound_or_explicitly_trusted(self):
        self.receipt.update(producer="code-sensei", producer_run_id="different-run")
        self.flush()
        self.assert_outcome(self.verify(), "invalid", "untrusted_artifact_producer", 8)
        self.assert_outcome(self.verify(trusted_producers=(("code-sensei", "wrong-run"),)),
                            "invalid", "untrusted_artifact_producer", 8)
        self.assert_outcome(self.verify(trusted_producers=(("code-sensei", "different-run"),)),
                            "verified", "terminal_export_verified", 0)

    def test_unsupported_schema_layout_and_authority_escalation(self):
        self.root_record["layout_version"] = True
        self.flush()
        self.assert_outcome(self.inspect(), "unsupported", "unsupported_layout_version", 4)
        self.root_record["layout_version"] = 1
        self.manifest["schema_versions"]["event"] = "sensei.workspace.event/2.0"
        self.flush()
        self.assert_outcome(self.verify(), "unsupported", "unsupported_schema_version", 4)
        self.manifest["schema_versions"]["event"] = "sensei.workspace.event/1.0"
        self.checkpoint["unrecognized"] = True
        self.flush()
        self.assert_outcome(self.verify(), "unsupported", "unexpected_fields", 4)
        del self.checkpoint["unrecognized"]
        self.checkpoint["record_authority"] = "derived_status"
        self.flush()
        self.assert_outcome(self.verify(), "invalid", "authority_escalation_refused", 8)
        self.checkpoint["record_authority"] = "immutable_export"
        self.manifest["storage_backend"]["kind"] = "actions_cache"
        self.flush()
        self.assert_outcome(self.inspect(), "unsupported", "unsupported_storage_backend", 4)

    def test_readonly_copy_cannot_claim_native_writer(self):
        self.manifest["authority_mode"] = "read_only_replica"
        self.flush()
        self.assert_outcome(self.verify(), "invalid", "readonly_copy_cannot_write", 8)
        self.manifest["writer_eligibility"] = "inspect_only"
        self.flush()
        self.assert_outcome(self.verify(), "invalid", "readonly_copy_cannot_write", 8)

    def test_redaction_checks_escaped_secret_tokens_and_never_echoes(self):
        marker = "fixture-sensitive-marker"
        self.checkpoint["output_refs"] = [self.artifact(
            (r'{"raw\u005fprompt":"' + marker + '"}').encode(),
        )]
        self.flush()
        report = self.verify()
        self.assert_outcome(report, "invalid", "secret_leak_detected", 8)
        self.assertNotIn(marker, json.dumps(report))
        self.checkpoint["contains_raw_prompt"] = True
        self.flush()
        self.assert_outcome(self.verify(), "invalid", "secret_leak_detected", 8)

    def test_redaction_covers_secret_aliases_and_recognizable_text_tokens(self):
        for key in ("secret", "token", "Credentials", "apiToken", "api-token", "set cookie"):
            with self.subTest(key=key):
                raw = json.dumps({"outer": [{key: {"nested": "fixture-value"}}]}).encode()
                self.checkpoint["output_refs"] = [self.artifact(raw)]
                self.flush()
                report = self.verify()
                self.assert_outcome(report, "invalid", "secret_leak_detected", 8)
                self.assertNotIn("fixture-value", json.dumps(report))
        for token in ("glpat-" + "x" * 20, "xoxb-" + "0" * 14, "Bearer synthetic",
                      "sk_test_" + "1" * 20, "AIza" + "x" * 35):
            with self.subTest(token=token):
                self.checkpoint["output_refs"] = [self.artifact(token.encode(), media="text/plain")]
                self.flush()
                report = self.verify()
                self.assert_outcome(report, "invalid", "secret_leak_detected", 8)
                self.assertNotIn(token, json.dumps(report))
        allowed = b'{"token":null,"credentials":false,"api_token":"","input_tokens":42}'
        self.checkpoint["output_refs"] = [self.artifact(allowed)]
        self.flush()
        self.assert_outcome(self.verify(), "verified", "terminal_export_verified", 0)

    def test_duplicate_members_and_bounded_reads(self):
        target = self.run / "checkpoints" / CHECKPOINT
        target.write_bytes(b'{"schema":"one","schema":"two"}')
        self.assert_outcome(self.verify(), "invalid", "invalid_workspace_json", 8)
        target.write_bytes(b" " * (1_048_576 + 1))
        self.assert_outcome(self.verify(), "unsupported", "read_limit_exceeded", 4)

    def test_relative_environment_root_refuses_unavailable_working_directory(self):
        with patch.dict(os.environ, {"SENSEI_DIR": self.root.name}, clear=True):
            with patch("os.getcwd", return_value=str(self.base)):
                report = inspect_workspace()
            self.assert_outcome(report, "verified", "workspace_manifest_verified", 0)
            self.assertEqual(report["root_source"], "env")

            with (
                patch("os.getcwd", side_effect=FileNotFoundError("private-cwd-marker")),
                contextlib.redirect_stdout(io.StringIO()) as out,
            ):
                self.assertEqual(main(["workspace", "inspect"]), 8)
            self.assert_outcome(json.loads(out.getvalue()), "invalid", "invalid_workspace_root", 8)
            self.assertNotIn("private-cwd-marker", out.getvalue())

    def test_cli_callbacks_and_root_config_precedence(self):
        parser = Parser()
        add_cli(parser.add_subparsers(required=True))
        config_parent = self.base / "config"
        config_parent.mkdir()
        config_path = config_parent / "settings.json"
        # The config path is absolute and its root is relative to its own directory.
        write(config_path, {"workspace": {"root": "../ws"}})
        with patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(io.StringIO()) as out:
            args = parser.parse_args(["workspace", "inspect", "--config", str(config_path)])
            self.assertEqual(args.handler(args), 0)
            result = json.loads(out.getvalue())
        self.assertEqual(result["root_source"], "config")
        self.assertEqual(result["status"], "verified")
        relocated = self.root
        with patch.dict(os.environ, {"SENSEI_DIR": ""}, clear=True):
            self.assert_outcome(inspect_workspace(config=config_path), "invalid", "invalid_workspace_root", 8)
            self.assertEqual(inspect_workspace(relocated, config=config_path)["root_source"], "cli")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            args = parser.parse_args([
                "checkpoint", "verify", "--sensei-dir", str(relocated), "--product", PRODUCT,
                "--run-namespace", self.ns, "--checkpoint", CHECKPOINT, "--stage-id", STAGE,
                "--max-age-seconds", "2147483647",
            ])
            self.assertEqual(args.handler(args), 0)
            self.assertEqual(json.loads(out.getvalue())["next_step"], "native_replay_check")
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as exit:
            parser.parse_args([
                "workspace", "inspect", "--sensei-dir", "private-marker",
                "--sensei-dir", "other-private-marker",
            ])
        self.assertEqual(exit.exception.code, 2)
        self.assertNotIn("private-marker", err.getvalue())
        doctor = argparse.ArgumentParser()
        add_doctor_args(doctor)
        self.assertEqual(doctor.parse_args(["--sensei-dir", "ws"]).sensei_dir, "ws")


if __name__ == "__main__":
    unittest.main()
