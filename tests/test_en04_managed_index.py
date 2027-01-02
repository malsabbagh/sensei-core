"""Tests for EN-04: Managed local index build, refresh, and revocation within approved scope."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

from test_k1 import _create, _git

from sensei_core.knowledge import _index_store as store
from sensei_core.knowledge import build_graph
from sensei_core.knowledge.index import Grant, IndexError
from sensei_core.knowledge.managed import (
    MANAGED_OUTCOMES,
    ManagedIndex,
    ManagedOptions,
    ManagedScope,
    evict_managed_cache,
    resolve_managed_projection,
    revoke_managed_scope,
)

BASE_SOURCES = {
    "pkg/__init__.py": b"",
    "pkg/backend.py": b"def answer():\n    return 42\n",
    "pkg/service.py": b"from .backend import answer\ndef run(): return answer()\n",
    "tests/test_service.py": b"from pkg.service import run\ndef test_run(): return run()\n",
}


class En04ManagedIndexTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory(prefix="sensei-en04-"))
        self.root = Path(tmp).resolve()
        self.repo = self.root / "repo"
        self.pin = _create(self.repo, BASE_SOURCES)
        self.cache_parent = self.root / "cache"
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.receipt = self.workspace / "native-receipt.json"
        self.receipt.write_text('{"receipt":"immutable-v1"}', encoding="utf-8")
        self.journal = self.workspace / "product-journal.json"
        self.journal.write_text('{"journal":"private-state"}', encoding="utf-8")
        self.grant = Grant("local-user", "demo-repo", "a" * 64, tuple(BASE_SOURCES))

    def _revision(self, ref: str, sources: dict[str, bytes], *, parent: str | None = None) -> tuple[str, str]:
        parent = self.pin[0] if parent is None else parent
        packet = bytearray(
            f"commit refs/heads/{ref}\n"
            "committer Fixture <fixture@example.invalid> 1700000002 +0000\n"
            f"data 7\nfixture\nfrom {parent}\n".encode()
        )
        packet.extend(b"deleteall\n")
        for path, data in sorted(sources.items()):
            packet.extend(f"M 100644 inline {path}\ndata {len(data)}\n".encode() + data + b"\n")
        _git(self.repo, "fast-import", "--quiet", "--done", payload=bytes(packet) + b"done\n")
        head = f"refs/heads/{ref}"
        return tuple(_git(self.repo, "rev-parse", head, f"{head}^{{tree}}").decode().splitlines())

    def _scope(self, **overrides) -> ManagedScope:
        defaults = {
            "repository": self.repo,
            "commit": self.pin[0],
            "tree": self.pin[1],
            "grant": self.grant,
            "role": "planner",
        }
        defaults.update(overrides)
        return ManagedScope(**defaults)

    def _manager(self, **kwargs) -> ManagedIndex:
        return ManagedIndex(
            cache_parent=self.cache_parent,
            workspace_root=self.workspace,
            **kwargs,
        )

    def test_cold_warm_no_cache_and_incremental_digest_parity(self):
        mgr = self._manager()
        scope = self._scope()

        # 1. no_cache builds cleanly in memory with zero cache creation
        nocache = mgr.resolve(scope, no_cache=True)
        self.assertEqual((nocache.status, nocache.outcome), ("ok", "no_cache"))
        self.assertEqual(nocache.report["observed_reads"]["cache_writes"], 0)
        self.assertFalse(self.cache_parent.exists())
        self.assertFalse(nocache.effects_occurred)

        # 2. preview never populates durable cache
        preview = mgr.resolve(scope, preview=True)
        self.assertEqual((preview.status, preview.outcome), ("ok", "no_cache"))
        self.assertEqual(preview.reason_code, "preview_ephemeral")
        self.assertFalse(self.cache_parent.exists())
        self.assertFalse(preview.effects_occurred)
        self.assertEqual(preview.graph_digest, nocache.graph_digest)

        # 3. cold build persists atomically with private permissions
        cold = mgr.resolve(scope)
        self.assertEqual((cold.status, cold.outcome), ("ok", "cold"))
        self.assertEqual(cold.report["observed_reads"]["cache_writes"], 1)
        self.assertTrue(cold.effects_occurred)
        self.assertEqual(cold.graph_digest, nocache.graph_digest)
        self.assertEqual(cold.facts_digest, nocache.facts_digest)
        entry = next(self.cache_parent.glob(f"{store._DIRECTORY}/*/index.json"))
        self.assertEqual(stat.S_IMODE(entry.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(entry.parent.stat().st_mode), 0o700)

        # 4. warm reuse reads verified cache with zero reparsing
        warm = mgr.resolve(scope)
        self.assertEqual((warm.status, warm.outcome), ("ok", "warm"))
        self.assertEqual(warm.report["observed_reads"]["cache_reads"], 1)
        self.assertEqual(warm.report["observed_reads"]["cache_writes"], 0)
        self.assertEqual(warm.report["observed_reads"]["syntax_misses"], 0)
        self.assertGreater(warm.report["observed_reads"]["reused_facts"], 0)
        self.assertEqual(warm.graph_digest, cold.graph_digest)
        self.assertEqual(warm.facts_digest, cold.facts_digest)

        # 5. preview can read warm verified cache without writing
        preview_warm = mgr.resolve(scope, preview=True)
        self.assertEqual((preview_warm.status, preview_warm.outcome), ("ok", "warm"))
        self.assertEqual(preview_warm.report["observed_reads"]["cache_writes"], 0)
        self.assertFalse(preview_warm.effects_occurred)

        # 6. changed tree without allow_refresh holds as stale
        updated_sources = {**BASE_SOURCES, "pkg/backend.py": b"def answer():\n    return 99\n"}
        target_pin = self._revision("updated", updated_sources)
        target_scope = self._scope(commit=target_pin[0], tree=target_pin[1])
        stale = mgr.resolve(target_scope, allow_refresh=False)
        self.assertEqual((stale.status, stale.outcome, stale.reason_code), ("hold", "stale", "refresh_not_authorized"))
        self.assertFalse(stale.effects_occurred)

        # 7. authorized incremental refresh matches clean rebuild digests exactly
        inc = mgr.resolve(
            target_scope,
            allow_refresh=True,
            base_commit=self.pin[0],
            base_tree=self.pin[1],
        )
        clean_rebuild = build_graph(
            self.repo, commit=target_pin[0], tree=target_pin[1], paths=self.grant.paths
        )
        self.assertEqual((inc.status, inc.outcome), ("ok", "incremental"))
        self.assertGreater(inc.report["observed_reads"]["syntax_hits"], 0)
        self.assertEqual(inc.report["observed_reads"]["syntax_misses"], 1)
        self.assertEqual(inc.graph.to_dict(), clean_rebuild.to_dict())
        self.assertEqual(inc.graph_digest, clean_rebuild.identity)
        self.assertIsNotNone(inc.impact)
        self.assertEqual(inc.impact.changed_paths, ("pkg/backend.py",))
        self.assertIn("pkg/service.py", inc.impact.callers)
        self.assertIn("tests/test_service.py", inc.impact.tests)

    def test_counterexamples_narrowed_grant_policy_role_selection_and_revocation(self):
        mgr = self._manager()
        base = mgr.resolve(self._scope(role="planner"))
        self.assertEqual(base.outcome, "cold")

        # Narrowed grant, changed role, changed policy, changed trust_domain, changed selection
        # MUST each map to an isolated partition with ZERO reuse from the base entry!
        variants = [
            ("narrowed_grant", self._scope(grant=replace(self.grant, paths=("pkg/service.py",)))),
            ("changed_role", self._scope(role="reviewer")),
            ("changed_policy", self._scope(grant=replace(self.grant, policy_digest="b" * 64))),
            ("changed_trust_domain", self._scope(grant=replace(self.grant, trust_domain="tenant-b"))),
            ("changed_selection", self._scope(selection_digest="c" * 64)),
        ]
        for label, variant_scope in variants:
            with self.subTest(variant=label):
                res = mgr.resolve(variant_scope)
                self.assertNotEqual(res.partition_key, base.partition_key)
                self.assertEqual(res.report["observed_reads"]["cache_reads"], 0)
                self.assertEqual(res.report["observed_reads"]["reused_facts"], 0)
                if label == "narrowed_grant":
                    self.assertEqual([f.path for f in res.graph.files], ["pkg/service.py"])
                    self.assertEqual(res.outcome, "partial")  # missing backend peer

        # Revoked grant refuses BEFORE touching source or cache
        with patch("sensei_core.knowledge.managed._git", side_effect=AssertionError("repo touched")):
            revoked = mgr.resolve(self._scope(revoked=True))
        self.assertEqual((revoked.status, revoked.outcome, revoked.reason_code), ("hold", "revoked", "revoked_grant"))
        self.assertEqual(revoked.report["observed_reads"]["files_read"], 0)
        self.assertEqual(revoked.report["observed_reads"]["cache_reads"], 0)
        self.assertFalse(revoked.effects_occurred)

        # Explicit revocation purges ONLY that scope's partition and preserves receipts & journals!
        rev_report = mgr.revoke(self._scope(role="planner"))
        self.assertEqual(rev_report["status"], "revoked")
        self.assertGreaterEqual(rev_report["removed_entries"], 1)
        self.assertTrue(rev_report["receipts_preserved"])
        self.assertEqual(self.receipt.read_text(encoding="utf-8"), '{"receipt":"immutable-v1"}')
        self.assertEqual(self.journal.read_text(encoding="utf-8"), '{"journal":"private-state"}')

    def test_partial_unsupported_and_expired_holds(self):
        mgr = self._manager(max_age_seconds=60)
        # Missing peer -> partial; require_complete=True turns it into a typed hold.
        narrow = self._scope(grant=replace(self.grant, paths=("pkg/service.py",)))
        held_partial = mgr.resolve(narrow, require_complete=True)
        self.assertEqual(
            (held_partial.status, held_partial.outcome, held_partial.reason_code),
            ("hold", "partial", "incomplete_coverage"),
        )

        # Unsupported version pin refuses before touching Git or cache.
        unsupported = mgr.resolve(self._scope(expected_extractor_version=999))
        self.assertEqual(
            (unsupported.status, unsupported.outcome, unsupported.reason_code),
            ("hold", "unsupported", "unsupported_version"),
        )
        self.assertIn(unsupported.outcome, MANAGED_OUTCOMES)

        # Expired entry under tighter caller max_age_seconds holds as stale without allow_refresh,
        # and refreshes cleanly when allow_refresh=True (RS-2764A0).
        full_res = mgr.resolve(self._scope())
        entry = self.cache_parent / store._DIRECTORY / full_res.partition_key / "index.json"
        self.assertTrue(entry.is_file())
        old_time = int(entry.stat().st_mtime) - 120
        os.utime(entry, (old_time, old_time))
        expired_hold = mgr.resolve(self._scope(), allow_refresh=False)
        self.assertEqual((expired_hold.status, expired_hold.outcome, expired_hold.reason_code), ("hold", "stale", "cache_expired"))
        recovered_caller = mgr.resolve(self._scope(), allow_refresh=True)
        self.assertEqual((recovered_caller.status, recovered_caller.outcome), ("ok", "incremental"))
        self.assertEqual(recovered_caller.graph_digest, full_res.graph_digest)
        self.assertEqual(mgr.resolve(self._scope()).outcome, "warm")

        # Store-level expiry (30+ days) holds without allow_refresh and refreshes cleanly with allow_refresh=True.
        os.utime(entry, (1, 1))
        store_expired = mgr.resolve(self._scope(), allow_refresh=False)
        self.assertEqual((store_expired.status, store_expired.outcome, store_expired.reason_code), ("hold", "stale", "cache_expired"))
        recovered_store = mgr.resolve(self._scope(), allow_refresh=True)
        self.assertEqual((recovered_store.status, recovered_store.outcome), ("ok", "incremental"))
        self.assertEqual(recovered_store.graph_digest, full_res.graph_digest)
        self.assertEqual(mgr.resolve(self._scope()).outcome, "warm")

        # RS-F5372D, RS-D81A2A & RS-FA27D8: Non-transient CacheMiss reasons fail closed with explicit typed outcomes.
        for miss_reason, expected_outcome, expected_code in (
            ("cache_corrupt", "stale", "cache_corrupt"),
            ("incomplete_source", "partial", "incomplete_source"),
            ("source_changed", "stale", "source_changed"),
            ("unsafe_cache", "revoked", "unsafe_cache"),
            ("cache_unsupported", "unsupported", "cache_unsupported"),
            ("cache_stale_custom", "unsupported", "cache_stale_custom"),
            ("bad reason with spaces!", "unsupported", "unknown_cache_error"),
        ):
            with (
                self.subTest(miss_reason=miss_reason),
                patch.object(store, "partition", side_effect=store.CacheMiss(miss_reason)),
            ):
                held_miss = mgr.resolve(self._scope(), fail_on_busy=False)
            self.assertEqual(
                (held_miss.status, held_miss.outcome, held_miss.reason_code, held_miss.effects_occurred),
                ("hold", expected_outcome, expected_code, False),
            )

        # RS-189A28: Tighter caller max_bytes refuses BEFORE calling _persist/publish,
        # preserving any prior verified snapshot byte-for-byte on disk!
        prior_bytes = entry.read_bytes()
        tiny_mgr = self._manager(max_bytes=32)
        with (
            patch("sensei_core.knowledge.managed._persist", side_effect=AssertionError("_persist must not run over max_bytes")),
            patch.object(store, "publish", side_effect=AssertionError("publish must not run over max_bytes")),
        ):
            over_cap = tiny_mgr.resolve(self._scope(), allow_refresh=True)
        self.assertEqual(
            (over_cap.status, over_cap.outcome, over_cap.reason_code, over_cap.effects_occurred),
            ("hold", "stale", "cache_capacity", False),
        )
        self.assertEqual(over_cap.report["observed_reads"]["cache_writes"], 0)
        self.assertEqual(entry.read_bytes(), prior_bytes)

        # RS-7C5A39 / RS-FA762D / RS-6EE1C8: Privacy refusal screens strictly BEFORE _persist/publish;
        # zero staging/index files are ever touched, and observed_reads accurately reports files_read.
        secret_repo = self.root / "secret_repo"
        secret_sym = "ghp_" + "x" * 24
        secret_pin = _create(secret_repo, {"sample.py": f"def {secret_sym}(): return 1\n".encode()})
        secret_scope = ManagedScope(
            repository=secret_repo,
            commit=secret_pin[0],
            tree=secret_pin[1],
            grant=Grant("local-user", "secret-demo", "e" * 64, ("sample.py",)),
            role="reviewer",
        )
        with (
            patch("sensei_core.knowledge.managed._persist", side_effect=AssertionError("_persist must not run on privacy refusal")),
            patch.object(store, "publish", side_effect=AssertionError("publish must not run on privacy refusal")),
            patch.object(store.os, "replace", side_effect=AssertionError("os.replace must not run on privacy refusal")),
        ):
            priv_hold = mgr.resolve(secret_scope)
        self.assertEqual(
            (priv_hold.status, priv_hold.outcome, priv_hold.reason_code, priv_hold.effects_occurred),
            ("hold", "revoked", "privacy_refused", False),
        )
        self.assertEqual(priv_hold.report["observed_reads"]["cache_writes"], 0)
        self.assertEqual(priv_hold.report["observed_reads"]["files_read"], 1)
        self.assertEqual(priv_hold.report["observed_reads"]["syntax_misses"], 1)
        part_dir = self.cache_parent / store._DIRECTORY / priv_hold.partition_key
        self.assertFalse((part_dir / store._PENDING).exists())
        self.assertFalse((part_dir / store._ENTRY).exists())
        if part_dir.exists():
            self.assertEqual(list(part_dir.iterdir()), [])

        # RS-4C1990: revoke_managed_scope includes partition_key on hold payloads.
        bad_ver_revoke = mgr.revoke(self._scope(expected_extractor_version=999))
        self.assertEqual(bad_ver_revoke["status"], "hold")
        self.assertIn("partition_key", bad_ver_revoke)
        self.assertIsNone(bad_ver_revoke["partition_key"])

    def test_concurrent_builders_and_interrupted_publication_never_expose_partial_record(self):
        mgr = self._manager()
        scope = self._scope()
        initial = mgr.resolve(scope)
        entry = next(self.cache_parent.glob(f"{store._DIRECTORY}/*/index.json"))
        published_bytes = entry.read_bytes()

        waiting, release = Event(), Event()

        def interrupt_replace(*_args, **_kwargs):
            waiting.set()
            if not release.wait(5):
                raise AssertionError("writer timed out waiting for release")
            raise OSError("synthetic crash mid-publication")

        with (
            ThreadPoolExecutor(max_workers=1) as pool,
            patch.object(store.os, "replace", side_effect=interrupt_replace),
        ):
            writer = pool.submit(mgr.resolve, scope, rebuild=True, fail_on_busy=True)
            try:
                self.assertTrue(waiting.wait(5))
                # Concurrent reader with fail_on_busy=True gets clean hold, never partial bytes
                busy = mgr.resolve(scope, fail_on_busy=True)
                self.assertEqual((busy.status, busy.reason_code), ("hold", "cache_busy"))
                # Concurrent reader with fail_on_busy=False falls back cleanly to in-memory graph (RS-B6FF97)
                fallback = mgr.resolve(scope, fail_on_busy=False)
                self.assertEqual((fallback.status, fallback.outcome, fallback.reason_code), ("ok", "no_cache", "cache_busy"))
                self.assertFalse(fallback.effects_occurred)
                self.assertEqual(fallback.graph_digest, initial.graph_digest)
                self.assertEqual(entry.read_bytes(), published_bytes)
            finally:
                release.set()
            writer_result = writer.result(timeout=5)
        self.assertEqual(writer_result.reason_code, "cache_unavailable")
        self.assertEqual(entry.read_bytes(), published_bytes)
        self.assertFalse(entry.with_name(store._PENDING).exists())
        # Subsequent read still sees complete verified generation!
        warm = mgr.resolve(scope)
        self.assertEqual((warm.status, warm.outcome), ("ok", "warm"))
        self.assertEqual(warm.graph_digest, initial.graph_digest)

    def test_eviction_preserves_receipts_and_never_executes_indexed_code(self):
        evil_sources = {
            "danger.py": b"assert False, 'INDEXED_CODE_MUST_NEVER_EXECUTE'\n"
                         b"def safe_symbol(): return 1\n",
        }
        evil_repo = self.root / "evil"
        pin = _create(evil_repo, evil_sources)
        mgr = self._manager()
        scope = ManagedScope(
            repository=evil_repo,
            commit=pin[0],
            tree=pin[1],
            grant=Grant("local-user", "evil", "d" * 64, ("danger.py",)),
            role="reviewer",
        )
        res = mgr.resolve(scope)
        self.assertEqual((res.status, res.outcome), ("ok", "cold"))
        self.assertEqual(res.report["facts"], 1)

        evicted = evict_managed_cache(
            cache_parent=self.cache_parent,
            workspace_root=self.workspace,
            remove_all=True,
            apply=True,
        )
        self.assertEqual(evicted["status"], "pruned")
        self.assertGreaterEqual(evicted["entries"], 1)
        self.assertTrue(evicted["receipts_preserved"])
        # Native receipts and private product journals are completely untouched!
        self.assertEqual(self.receipt.read_text(encoding="utf-8"), '{"receipt":"immutable-v1"}')
        self.assertEqual(self.journal.read_text(encoding="utf-8"), '{"journal":"private-state"}')

    def test_managed_cli_resolve_revoke_and_evict(self):
        repo_root = Path(__file__).resolve().parents[1]
        env = {"PYTHONPATH": str(repo_root / "src"), "PATH": os.environ.get("PATH", "")}
        base_args = [
            sys.executable, "-B", "-m", "sensei_core", "knowledge", "managed",
        ]
        scope_args = [
            "--repo", str(self.repo),
            "--commit", self.pin[0],
            "--tree", self.pin[1],
            "--trust-domain", self.grant.trust_domain,
            "--repository-id", self.grant.repository_id,
            "--policy-digest", self.grant.policy_digest,
            "--role", "qa",
            "--cache-parent", str(self.cache_parent),
            "--workspace-root", str(self.workspace),
            *(arg for p in self.grant.paths for arg in ("--allow", p)),
        ]
        cold = subprocess.run(
            [*base_args, "resolve", *scope_args],
            check=False, capture_output=True, text=True, env=env, timeout=15,
        )
        self.assertEqual(cold.returncode, 0, cold.stderr)
        self.assertEqual(json.loads(cold.stdout)["outcome"], "cold")

        warm = subprocess.run(
            [*base_args, "resolve", *scope_args],
            check=False, capture_output=True, text=True, env=env, timeout=15,
        )
        self.assertEqual(warm.returncode, 0, warm.stderr)
        self.assertEqual(json.loads(warm.stdout)["outcome"], "warm")

        revoked = subprocess.run(
            [*base_args, "resolve", *scope_args, "--revoked"],
            check=False, capture_output=True, text=True, env=env, timeout=15,
        )
        self.assertEqual(revoked.returncode, 1)
        self.assertEqual(json.loads(revoked.stdout)["outcome"], "revoked")

        purge = subprocess.run(
            [*base_args, "revoke", *scope_args],
            check=False, capture_output=True, text=True, env=env, timeout=15,
        )
        self.assertEqual(purge.returncode, 0, purge.stderr)
        self.assertEqual(json.loads(purge.stdout)["status"], "revoked")

        evict = subprocess.run(
            [*base_args, "evict", "--cache-parent", str(self.cache_parent), "--workspace-root", str(self.workspace), "--all", "--apply"],
            check=False, capture_output=True, text=True, env=env, timeout=15,
        )
        self.assertEqual(evict.returncode, 0, evict.stderr)
        self.assertEqual(self.receipt.read_text(encoding="utf-8"), '{"receipt":"immutable-v1"}')


if __name__ == "__main__":
    unittest.main()
