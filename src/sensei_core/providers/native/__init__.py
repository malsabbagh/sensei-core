"""Fixture-qualified native protocol adapters with host-owned isolation and effects."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from ...privacy import Boundary, Prepared, PrivacyError
from ...usage import Units
from .. import Route
from ._protocol import NativeError, arguments, decode_output

_ID = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")
_DIGEST = re.compile(r"[a-f0-9]{64}")
_ENV = (("LANG", "C"), ("LC_ALL", "C"), ("PATH", ""))


@dataclass(frozen=True, repr=False)
class HostGrant:
    operation_id: str
    route: Route
    route_alias: str
    attempt: int
    packet: Prepared
    executable_sha256: str
    timeout_seconds: int
    max_response_bytes: int
    admission: str


@dataclass(frozen=True, repr=False)
class Launch:
    argv: tuple[str, ...]
    executable_sha256: str
    environment: tuple[tuple[str, str], ...]
    stdin: bytes
    files: tuple[tuple[str, bytes], ...]
    timeout_seconds: int
    max_response_bytes: int


@dataclass(frozen=True)
class Isolation:
    """A trusted host's attestation to the exact fixture launch."""

    launch_digest: str
    private_selection: bool
    ambient_denied: bool
    network_denied: bool
    owns_process_tree: bool


@dataclass(frozen=True, repr=False)
class Capture:
    """A bounded host capture after the whole owned process tree is stopped."""

    state: str
    cleanup_verified: bool
    stdout: bytes = b""
    stderr_bytes: int = 0


@dataclass(frozen=True)
class NativeReport:
    operation_id: str
    state: str
    reason: str
    cleanup_verified: bool

    def to_dict(self):
        return {
            "version": 1, "operation_id": self.operation_id, "state": self.state,
            "reason": self.reason, "cleanup_verified": self.cleanup_verified,
            "action": "reconcile_original" if self.state == "unknown" else "none",
        }


@dataclass(frozen=True, repr=False)
class NativeOutcome:
    report: NativeReport
    response: Prepared | None = None
    usage: Units | None = None

    def to_dict(self):
        return self.report.to_dict()


class Host(Protocol):
    def admit(self, grant: HostGrant, launch: Launch) -> Isolation | None:
        """Validate native grant, owner, exact executable and planned confinement."""
        ...

    def claim(self, grant: HostGrant, launch_digest: str) -> NativeReport | None:
        """Atomically claim once by operation ID, returning the retained report on replay.

        Hold an unknown report durably for a newly acquired claim until finish.
        Refuse a changed binding. Return None only for a newly committed claim.
        """
        ...

    def run(self, launch: Launch, *, canceled: Callable[[], bool]) -> Capture:
        """Recheck the pinned executable and run the exact isolated command once."""
        ...

    def finish(self, grant: HostGrant, report: NativeReport) -> None:
        """Commit the result for the original claim and preserve unknown holds."""
        ...


def launch_digest(grant: HostGrant, launch: Launch) -> str:
    """Bind admission to the chosen route, sealed payload and exact launch."""
    record = {
        "version": 1, "operation_id": grant.operation_id, "route_alias": grant.route_alias,
        "attempt": grant.attempt, "admission": grant.admission, "route": grant.route.explain(),
        "argv": launch.argv, "executable_sha256": launch.executable_sha256,
        "environment": launch.environment, "stdin_sha256": hashlib.sha256(launch.stdin).hexdigest(),
        "files": [(name, hashlib.sha256(content).hexdigest()) for name, content in launch.files],
        "timeout_seconds": launch.timeout_seconds, "max_response_bytes": launch.max_response_bytes,
    }
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()


def _validate(grant):
    if (
        type(grant) is not HostGrant
        or any(type(text) is not str or not _ID.fullmatch(text) for text in (
            grant.operation_id, grant.route_alias, grant.admission,
        ))
        or type(grant.attempt) is not int or not 1 <= grant.attempt < 2**31
        or type(grant.executable_sha256) is not str or not _DIGEST.fullmatch(grant.executable_sha256)
        or type(grant.route) is not Route or type(grant.packet) is not Prepared
    ):
        raise NativeError("invalid_native_grant")
    route = grant.route
    if (
        route.profile.mode != "cli" or not route.profile.executable or route.profile.requires_network
        or route.credential_ref is not None or route.selection.tools or route.selection.schemas
    ):
        raise NativeError("native_route_held")
    limits = dict(route.limits)
    for value, field, hard_limit in (
        (grant.timeout_seconds, "timeout_seconds", 600),
        (grant.max_response_bytes, "max_output_bytes", 1048576),
    ):
        if type(value) is not int or not 0 < value <= min(limits.get(field, 0), hard_limit):
            raise NativeError("native_limit_held")
    return arguments(route.profile, route.selection.reasoning)


def _check_files(files):
    # Hidden profiles, repository metadata and runtime startup files stay out.
    reserved = {"agents.md", "gemini.md", "claude.md"}
    if any(any(part.startswith(".") or part.casefold() in reserved for part in name.split("/"))
           for name, _ in files):
        raise NativeError("native_workspace_held")


def _execute(grant, launch, digest, host, boundary, canceled):
    def report(state, reason, clean=False):
        return NativeReport(grant.operation_id, state, reason, clean)

    try:
        if canceled():
            return NativeOutcome(report("not_sent", "canceled", True))
    except Exception:  # noqa: BLE001 - A failed cancellation callback prevents the claim.
        return NativeOutcome(report("not_sent", "cancellation_unavailable", True))

    try:
        retained = host.claim(grant, digest)
    except Exception:  # noqa: BLE001 - A host claim failure may follow a durable reservation.
        return NativeOutcome(report("unknown", "claim_unconfirmed"))
    if retained is not None:
        if (
            type(retained) is not NativeReport or type(retained.operation_id) is not str
            or retained.operation_id != grant.operation_id or type(retained.state) is not str
            or retained.state not in ("unknown", "acknowledged", "not_sent")
            or type(retained.cleanup_verified) is not bool
            or (retained.state != "unknown" and not retained.cleanup_verified)
        ):
            return NativeOutcome(report("unknown", "claim_unconfirmed"))
        # Host reasons are untrusted metadata. Replay exposes only the checked state.
        return NativeOutcome(report(retained.state, "retained_outcome", retained.cleanup_verified))

    response = usage = None
    clean = False
    try:
        if canceled():
            result = report("not_sent", "canceled", True)
        else:
            started = time.monotonic()
            capture = host.run(launch, canceled=canceled)
            clean = type(capture) is Capture and capture.cleanup_verified is True
            if not clean:
                result = report("unknown", "cleanup_unconfirmed")
            elif capture.state == "failed_launch":
                result = report("not_sent", "launch_failed", True)
            elif canceled() or capture.state == "canceled":
                result = report("unknown", "canceled", True)
            elif capture.state == "timeout" or time.monotonic() - started >= launch.timeout_seconds:
                result = report("unknown", "timed_out", True)
            elif (
                capture.state != "exited"
                or type(capture.stdout) is not bytes
                or len(capture.stdout) > launch.max_response_bytes
                or type(capture.stderr_bytes) is not int
                or capture.stderr_bytes != 0
            ):
                result = report("unknown", "invalid_native_output", True)
            else:
                text, usage = decode_output(capture.stdout, grant.route.profile)
                response = boundary.receive(
                    {"text": text}, route=grant.route_alias, attempt=grant.attempt,
                    capacity=launch.max_response_bytes,
                )
                result = report("acknowledged", "response_screened", True)
    except (NativeError, PrivacyError):
        result = report("unknown", "invalid_native_output", clean)
    except Exception:  # noqa: BLE001 - An owned launch failure can leave execution uncertain.
        result = report("unknown", "execution_unconfirmed", clean)

    try:
        host.finish(grant, result)
    except Exception:  # noqa: BLE001 - A failing settlement callback leaves settlement uncertain.
        return NativeOutcome(report("unknown", "settlement_unconfirmed", clean))
    if result.state != "acknowledged":
        return NativeOutcome(result)
    return NativeOutcome(result, response, usage)


def dispatch(grant: HostGrant, *, boundary: Boundary, host: Host, canceled=lambda: False) -> NativeOutcome:
    """Check the sealed P3 input, claim once, and retain uncertain native outcomes."""
    operation = grant.operation_id if (
        type(grant) is HostGrant and type(grant.operation_id) is str
        and _ID.fullmatch(grant.operation_id)
    ) else "unavailable"
    outcome = None
    claim_possible = False
    try:
        argv = _validate(grant)
        if type(boundary) is not Boundary:
            raise NativeError("privacy_boundary_required")

        body, files = grant.packet.body, grant.packet.files
        if type(body) is not bytes or type(files) is not tuple or any(
            type(item) is not tuple or len(item) != 2
            or type(item[0]) is not str or type(item[1]) is not bytes
            for item in files
        ):
            raise NativeError("invalid_native_grant")
        _check_files(files)
        limit = dict(grant.route.limits).get("max_input_bytes")
        if limit is None or len(body) + sum(
            len(name) + len(content) for name, content in files
        ) > limit:
            raise NativeError("native_limit_held")
        launch = Launch(
            argv, grant.executable_sha256, _ENV, body, files,
            grant.timeout_seconds, grant.max_response_bytes,
        )
        digest = launch_digest(grant, launch)
        try:
            attested = host.admit(grant, launch)
        except Exception:  # noqa: BLE001 - Withhold host admission errors before the claim.
            raise NativeError("admission_unavailable") from None
        if type(attested) is not Isolation or attested.launch_digest != digest or not all(
            value is True for value in (
                attested.private_selection, attested.ambient_denied,
                attested.network_denied, attested.owns_process_tree,
            )
        ):
            raise NativeError("native_isolation_required")

        def sink(screened_body, screened_files):
            nonlocal outcome, claim_possible
            if screened_body != launch.stdin or screened_files != launch.files:
                outcome = NativeOutcome(NativeReport(operation, "not_sent", "binding_mismatch", True))
                return
            claim_possible = True
            outcome = _execute(grant, launch, digest, host, boundary, canceled)

        boundary.dispatch(
            grant.packet, channel="native", route=grant.route_alias, attempt=grant.attempt,
            sink=sink, isolated=True,
        )
    except (NativeError, PrivacyError) as error:
        if not claim_possible:
            return NativeOutcome(NativeReport(operation, "not_sent", str(error), True))
        return NativeOutcome(NativeReport(operation, "unknown", "execution_unconfirmed", False))
    except Exception:  # noqa: BLE001 - Preserve claim uncertainty for unexpected boundary failures.
        if not claim_possible:
            return NativeOutcome(NativeReport(operation, "not_sent", "admission_unavailable", True))
        return NativeOutcome(NativeReport(operation, "unknown", "execution_unconfirmed", False))
    return outcome
