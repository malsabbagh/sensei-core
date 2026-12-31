"""Offline fixture process transcripts and host lifecycle checks."""

import hashlib
import json
import os
import selectors
import signal
import subprocess
import sys
import time
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from sensei_core.config import resolve
from sensei_core.privacy import Boundary, NativeWorkspace, PrivacyError, PrivacySession
from sensei_core.providers import Registry, Selection, resolve_route
from sensei_core.providers.native import (
    Capture,
    HostGrant,
    Isolation,
    NativeReport,
    dispatch,
    launch_digest,
)

_FAKE = r'''
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

mode, excluded = SETTINGS
root = Path.cwd()
child = None
if mode in ("wait", "late", "timeout"):
    child = subprocess.Popen([sys.executable, "-B", "-c", "import time; time.sleep(15)"])

def on_signal(sig, frame):
    if child is not None:
        child.wait(timeout=2)
    raise SystemExit(0)

signal.signal(signal.SIGTERM, on_signal)
if child is not None:
    # The host may signal our process group as soon as child.pid appears.
    pending = root / "child.pid.tmp"
    pending.write_text(str(child.pid))
    pending.replace(root / "child.pid")

def guard(event, args):
    if event.startswith("socket.") or event in ("subprocess.Popen", "os.system"):
        raise PermissionError("fixture operation denied")
    if event == "open" and isinstance(args[0], (str, bytes)):
        target = Path(os.fsdecode(args[0])).resolve()
        if not target.is_relative_to(root):
            raise PermissionError("fixture path denied")

sys.addaudithook(guard)
blocked = []
for raw in excluded:
    try:
        Path(raw).read_text()
    except PermissionError:
        blocked.append(True)
    else:
        blocked.append(False)

stdin = json.load(sys.stdin)
args = sys.argv[1:]
model = args[args.index("--model") + 1]
observation = {
    "argv": args, "files": sorted(str(f.relative_to(root)) for f in root.rglob("*") if f.is_file()),
    "environment": dict(os.environ), "stdin": stdin, "blocked": blocked,
    "selected": (root / "selected.txt").read_text(),
}
text = json.dumps(observation)
if mode == "privacy-refusal":
    text = "Synthetic result references .ssh/config"
if "exec" in args:
    assert args[:5] == ["--no-daemon", "--ask-for-approval", "never", "exec", "--json"]
    rows = [
        {"type": "thread.started", "thread_id": "fixture-thread"},
        {"type": "turn.started"},
        {"type": "item.completed", "item": {"type": "agent_message", "text": text}},
        {"type": "turn.completed", "usage": {
            "input_tokens": 10, "cached_input_tokens": 2, "output_tokens": 3,
        }},
    ]
else:
    assert args[:5] == ["--output-format", "stream-json", "--approval-mode", "default", "--sandbox"]
    rows = [
        {"type": "init", "model": model},
        {"type": "message", "role": "assistant", "delta": True, "content": text},
        {"type": "result", "status": "success", "model": model, "stats": {
            "input_tokens": 10, "output_tokens": 3, "tool_calls": 0,
        }},
    ]
if mode == "drift":
    rows[-1] = {"type": "tool.call"}
if mode == "missing-tool-count":
    del rows[-1]["stats"]["tool_calls"]
if mode == "invalid":
    print("{broken")
    raise SystemExit(0)
if mode == "oversized":
    print("x" * 20000, flush=True)
    raise SystemExit(0)
if mode in ("wait", "timeout"):
    time.sleep(15)
if mode == "late":
    time.sleep(1.2)
for row in rows:
    print(json.dumps(row), flush=True)
if child is not None:
    child.terminate()
    child.wait(timeout=2)
'''


class FakeHost:
    """Run approved original fixture code, with a cooperative in-process file gate."""

    def __init__(self, executable):
        self.executable = executable
        self.pending = {}
        self.runs = 0
        self.refuse = False
        self.fail_launch = False
        self.cancellation_path = None
        self.child_pid = None
        self.workspace = None
        self.force_late = False

    def admit(self, grant, launch):
        if (
            self.refuse or grant.admission != "fixture-grant"
            or launch.argv[0] != str(self.executable)
            or hashlib.sha256(self.executable.read_bytes()).hexdigest() != launch.executable_sha256
        ):
            return None
        return Isolation(launch_digest(grant, launch), True, True, True, True)

    def claim(self, grant, digest):
        retained = self.pending.get(grant.operation_id)
        if retained is not None:
            previous, report = retained
            if previous != digest:
                raise ValueError("changed binding")
            return report
        self.pending[grant.operation_id] = (
            digest, NativeReport(grant.operation_id, "unknown", "pending", False),
        )
        return None

    def finish(self, grant, report):
        digest, _ = self.pending[grant.operation_id]
        self.pending[grant.operation_id] = digest, report

    def run(self, launch, *, canceled):
        self.runs += 1
        if self.fail_launch:
            return Capture("failed_launch", True)
        with TemporaryDirectory(prefix="sensei-native-fixture-") as temporary:
            work = Path(temporary).resolve()
            self.workspace = work
            for name, content in launch.files:
                path = work / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            self.cancellation_path = work / "child.pid"
            if hashlib.sha256(self.executable.read_bytes()).hexdigest() != launch.executable_sha256:
                return Capture("failed_launch", True)
            process = subprocess.Popen(
                launch.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd=work, env=dict(launch.environment), start_new_session=True,
            )
            try:
                return self._capture(process, launch, canceled)
            finally:
                if process.returncode is None:
                    self._stop(process)
                for stream in (process.stdin, process.stdout, process.stderr):
                    stream.close()
                if self.cancellation_path.is_file():
                    self.child_pid = int(self.cancellation_path.read_text())

    @staticmethod
    def _stop(process):
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=3)

    def _capture(self, process, launch, canceled):
        process.stdin.write(launch.stdin)
        process.stdin.close()
        stdout, stderr_bytes = bytearray(), 0
        state = "exited"
        deadline = time.monotonic() + launch.timeout_seconds + (2 if self.force_late else 0)
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            selector.register(process.stderr, selectors.EVENT_READ)
            while selector.get_map() or process.poll() is None:
                if canceled():
                    state = "canceled"
                    break
                if time.monotonic() >= deadline:
                    state = "timeout"
                    break
                for event, _ in selector.select(0.01):
                    block = os.read(event.fileobj.fileno(), min(4096, launch.max_response_bytes + 1))
                    if not block:
                        selector.unregister(event.fileobj)
                    elif event.fileobj is process.stdout:
                        stdout.extend(block)
                    else:
                        stderr_bytes += len(block)
                if len(stdout) + stderr_bytes > launch.max_response_bytes:
                    state = "output_capacity"
                    break
        if state != "exited":
            self._stop(process)
        status = process.wait(timeout=1)
        if state == "exited" and status != 0:
            state = "failed_exit"
        return Capture(state, process.returncode is not None, bytes(stdout), stderr_bytes)


@unittest.skipUnless(os.name == "posix", "owned synthetic POSIX fixture")
class NativeTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        source = self.root / "source"
        (source / ".git").mkdir(parents=True)
        self.excluded = [source / ".git" / "objects", source / "unselected.txt", source / ".profile"]
        for path in self.excluded:
            path.write_text("synthetic-disabled-canary")

    def grant(self, boundary, provider="codex", scenario="ok", *, files=None, needs_network=False):
        fixture = self.root / (provider + "-" + scenario)
        fixture.write_text(
            f"#!{sys.executable} -B\nSETTINGS = {(scenario, [str(p) for p in self.excluded])!r}\n"
            + _FAKE,
        )
        fixture.chmod(0o700)
        registry = Registry.from_document({"version": 1, "profiles": [{
            "provider": provider, "model": "fixture-model", "mode": "cli",
            "requires_network": needs_network, "reasoning": [], "schemas": False, "tools": False,
            "limits": {"timeout_seconds": 4, "max_input_bytes": 8192, "max_output_bytes": 8192},
            "executable": str(fixture),
        }]})
        plan = resolve(invocation={"provider": provider, "allow_network": needs_network})
        route = resolve_route(
            registry, plan, Selection.from_document(
                {"version": 1, "model": "fixture-model", "mode": "cli"},
            ), trusted_executables=(str(fixture),),
        )
        workspace = NativeWorkspace(files or (("selected.txt", "safe selected text"),))
        packet = boundary.prepare(
            "native", {"prompt": "contact fixture-only@example.org"},
            route="fixture", attempt=1, capacity=8192, workspace=workspace,
        )
        grant = HostGrant(
            "operation", route, "fixture", 1, packet,
            hashlib.sha256(fixture.read_bytes()).hexdigest(), 1 if scenario in ("late", "timeout") else 4,
            4096, "fixture-grant",
        )
        return grant, FakeHost(fixture)

    def test_both_protocols_and_qualified_fixture_view(self):
        for provider in ("codex", "gemini-cli"):
            with self.subTest(provider=provider), PrivacySession() as session:
                boundary = Boundary(session, native_routes=("fixture",))
                grant, host = self.grant(boundary, provider)
                with patch.dict(os.environ, {
                    "GEMINI_API_KEY": "synthetic-parent-only",
                    "PYTHONPATH": str(self.root / "ambient"),
                    "TMPDIR": str(self.root),
                    "PATH": str(self.root / "parent-bin"),
                    "LANG": "fixture-parent-locale",
                }):
                    outcome = dispatch(grant, boundary=boundary, host=host)
                self.assertEqual((outcome.report.state, outcome.report.reason),
                                 ("acknowledged", "response_screened"))
                self.assertEqual(outcome.usage.input, 10)
                record = json.loads(json.loads(outcome.response.body)["text"])
                self.assertEqual(record["blocked"], [True, True, True])
                self.assertEqual(record["files"], ["selected.txt"])
                self.assertEqual(record["selected"], "safe selected text")
                environment = record["environment"]
                if sys.platform == "darwin":
                    # Darwin adds this when Python starts. Recognize only its observed UID form.
                    text_encoding = environment.pop("__CF_USER_TEXT_ENCODING", None)
                    if text_encoding is not None:
                        self.assertEqual(text_encoding.lower(), f"{os.geteuid():#x}:0x0:0x0")
                self.assertEqual(environment, {"LANG": "C", "LC_ALL": "C", "PATH": ""})
                self.assertNotIn("example.org", json.dumps(record["stdin"]))
                self.assertFalse(host.workspace.exists())
                self.assertNotIn("selected", json.dumps(outcome.to_dict()))
                self.assertEqual(host.runs, 1)

    def test_admission_drift_workspace_and_packet_held_before_spawn(self):
        with PrivacySession() as session:
            boundary = Boundary(session, native_routes=("fixture",))
            with self.assertRaisesRegex(PrivacyError, "^policy_block$"):
                self.grant(boundary, files=((".git/config", "demo"),))
            for variant in ("live", "hidden", "exec_changed", "packet_changed", "host_refused"):
                with self.subTest(variant=variant):
                    files = ((".fixture/settings", "demo"),) if variant == "hidden" else None
                    grant, host = self.grant(boundary, files=files, needs_network=variant == "live")
                    if variant == "exec_changed":
                        host.executable.write_text("fixture drift")
                    if variant == "packet_changed":
                        grant = replace(grant, packet=replace(grant.packet, body=b"changed"))
                    host.refuse = variant == "host_refused"
                    outcome = dispatch(grant, boundary=boundary, host=host)
                    self.assertEqual(outcome.report.state, "not_sent")
                    self.assertEqual(host.runs, 0)
                    self.assertFalse(host.pending)

    def test_failed_launch_invalid_drift_and_unknown_replay(self):
        with PrivacySession() as session:
            boundary = Boundary(session, native_routes=("fixture",))
            for variant in ("failed-launch", "invalid", "drift", "oversized"):
                with self.subTest(variant=variant):
                    grant, host = self.grant(boundary, scenario=variant)
                    host.fail_launch = variant == "failed-launch"
                    first = dispatch(grant, boundary=boundary, host=host)
                    replay = dispatch(grant, boundary=boundary, host=host)
                    if host.fail_launch:
                        self.assertEqual(first.report.state, "not_sent")
                        self.assertEqual(first.report.reason, "launch_failed")
                    else:
                        self.assertEqual(first.report.state, "unknown")
                        self.assertEqual(replay.to_dict()["action"], "reconcile_original")
                        changed = replace(grant, max_response_bytes=1024)
                        self.assertEqual(dispatch(changed, boundary=boundary, host=host).report.state,
                                         "unknown")
                    self.assertTrue(first.report.cleanup_verified)
                    self.assertEqual(host.runs, 1)
                    self.assertIsNone(replay.response)

    def test_response_privacy_refusal_preserves_verified_hold_on_replay(self):
        with PrivacySession() as session:
            boundary = Boundary(session, native_routes=("fixture",))
            grant, host = self.grant(boundary, scenario="privacy-refusal")
            with patch.object(
                Boundary, "receive", autospec=True, side_effect=Boundary.receive,
            ) as receive:
                first = dispatch(grant, boundary=boundary, host=host)
                replay = dispatch(grant, boundary=boundary, host=host)
            receive.assert_called_once_with(
                boundary, {"text": "Synthetic result references .ssh/config"},
                route=grant.route_alias, attempt=grant.attempt, capacity=grant.max_response_bytes,
            )

        self.assertEqual(first.report.reason, "invalid_native_output")
        self.assertEqual(replay.report.reason, "retained_outcome")
        for outcome in (first, replay):
            self.assertEqual(outcome.report.state, "unknown")
            self.assertTrue(outcome.report.cleanup_verified)
            self.assertEqual(outcome.to_dict()["action"], "reconcile_original")
            self.assertIsNone(outcome.response)
            self.assertIsNone(outcome.usage)
        self.assertFalse(host.workspace.exists())
        self.assertEqual(host.runs, 1)

    def test_cancellation_stops_owned_child_and_late_acknowledgement_stays_unknown(self):
        for scenario in ("wait", "late", "timeout"):
            with self.subTest(scenario=scenario), PrivacySession() as session:
                boundary = Boundary(session, native_routes=("fixture",))
                grant, host = self.grant(boundary, scenario=scenario)
                host.force_late = scenario == "late"

                def canceled(scenario=scenario, host=host):
                    return scenario == "wait" and host.cancellation_path is not None and (
                        host.cancellation_path.is_file()
                    )

                outcome = dispatch(grant, boundary=boundary, host=host, canceled=canceled)
                self.assertEqual(outcome.report.state, "unknown")
                self.assertEqual(outcome.report.reason, "canceled" if scenario == "wait" else "timed_out")
                self.assertTrue(outcome.report.cleanup_verified)
                self.assertIsNone(outcome.response)
                self.assertFalse(host.workspace.exists())
                self.assertGreater(host.child_pid, 0)
                with self.assertRaises(ProcessLookupError):
                    os.kill(host.child_pid, 0)
                self.assertEqual(dispatch(grant, boundary=boundary, host=host).report.state, "unknown")
                self.assertEqual(host.runs, 1)


    def test_missing_gemini_tool_count_is_unknown_after_launch(self):
        with PrivacySession() as session:
            boundary = Boundary(session, native_routes=("fixture",))
            grant, host = self.grant(boundary, "gemini-cli", scenario="missing-tool-count")
            result = dispatch(grant, boundary=boundary, host=host)
            replay = dispatch(grant, boundary=boundary, host=host)
        self.assertEqual((result.report.state, result.report.reason), ("unknown", "invalid_native_output"))
        self.assertEqual(replay.report.state, "unknown")
        self.assertEqual(host.runs, 1)
        self.assertIsNone(result.response)
        self.assertTrue(result.report.cleanup_verified)

    def test_retained_native_report_requires_verified_terminal_cleanup(self):
        with PrivacySession() as session:
            boundary = Boundary(session, native_routes=("fixture",))
            grant, host = self.grant(boundary)
            for cleanup in (1, False, True):
                with self.subTest(cleanup=cleanup):
                    report = NativeReport(grant.operation_id, "acknowledged", "private host narrative", cleanup)
                    host.pending[grant.operation_id] = (None, report)
                    with patch.object(host, "claim", return_value=report):
                        result = dispatch(grant, boundary=boundary, host=host)
                    expected = ("acknowledged", "retained_outcome") if cleanup is True else ("unknown", "claim_unconfirmed")
                    self.assertEqual((result.report.state, result.report.reason), expected)
                    self.assertNotIn("private", json.dumps(result.to_dict()))
                    self.assertIsNone(result.response)
            self.assertEqual(host.runs, 0)

    def test_boundary_mismatch_never_claims_and_failed_settlement_cannot_dispatch_again(self):
        def mismatched(_boundary, _prepared, *, sink, **_policy):
            return sink(b"changed", ())

        with PrivacySession() as session:
            boundary = Boundary(session, native_routes=("fixture",))
            grant, host = self.grant(boundary)
            with patch.object(Boundary, "dispatch", autospec=True, side_effect=mismatched):
                result = dispatch(grant, boundary=boundary, host=host)
            self.assertEqual((result.report.state, result.report.reason), ("not_sent", "binding_mismatch"))
            self.assertEqual(host.pending, {})
            self.assertEqual(host.runs, 0)

            with patch.object(host, "finish", side_effect=OSError):
                result = dispatch(grant, boundary=boundary, host=host)
            self.assertEqual((result.report.state, result.report.reason), ("unknown", "settlement_unconfirmed"))
            replay = dispatch(grant, boundary=boundary, host=host)
            self.assertEqual(replay.report.state, "unknown")
            self.assertEqual(host.runs, 1)
