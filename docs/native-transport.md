# Native CLI fixture transports

Core supports two closed, offline protocol fixtures. A product supplies
its own grant, isolation implementation, process owner and durable claim
journal. The package ships the argument builders, event decoders and
one-attempt dispatch rules. There is no default launcher.

| Route | Request and result | Availability |
| --- | --- | --- |
| `codex` | Fresh `exec --json`, exact declared model and optional native effort, sanitized JSON on stdin, one text response and usage in a four-event JSON Lines fixture | Offline fixture |
| `gemini-cli` | Fresh `stream-json`, exact declared model, sanitized JSON on stdin, one or more assistant text deltas, successful result and zero tool calls | Offline fixture |
| Network, account, inherited profile, arbitrary tools, schema flags, resume and other protocols | Held before starting a process | Requires separate support and qualification |

The Codex fixture follows the thread, turn, message and terminal pattern in
ManagerSensei's `planner_cli_transport.py` and QASensei's
`planner/native_codex.py`. The argument restrictions and Gemini success
transcript follow ReviewSensei's `providers/native_cli.py` and its synthetic
unit tests. CodeSensei's configured Codex runtime has separate installation
and capability checks. The fixtures are intentionally strict about event
order and fields. A change in a vendor executable or event envelope needs
a separately reviewed profile and fixture.

## Admitting and running a fixture

Create an L1 CLI route with an exact executable path and these ceilings
`timeout_seconds`, `max_input_bytes` and `max_output_bytes`. Configure the
fixture profile with `requires_network: false`. Prepare a native P3
projection from a product-approved list of UTF-8 files. Provide the
version-pinned executable digest from the host's maintained approval,
rather than hashing an executable selected by an untrusted request.

```python
from sensei_core.privacy import Boundary, NativeWorkspace, PrivacySession
from sensei_core.providers.native import HostGrant, dispatch

with PrivacySession() as session:
    boundary = Boundary(session, native_routes=("fixture",))
    packet = boundary.prepare(
        "native", {"prompt": "Summarize the selected text."},
        route="fixture", attempt=1, capacity=4096,
        workspace=NativeWorkspace((("selected.txt", "Example input"),)),
    )
    grant = HostGrant(
        "demo-operation", route, "fixture", 1, packet,
        approved_executable_sha256, 5, 4096, "demo-approval",
    )
    result = dispatch(grant, boundary=boundary, host=approved_fixture_host)
    print(result.to_dict())
```

The operator supplies `route`, `approved_executable_sha256` and
`approved_fixture_host` from the configured host. An unapproved binding
returns `not_sent` with `native_isolation_required`.

The host's admission callback checks authority and attests the exact launch
binding. Admission is local verification and performs no launch. The
runtime must deny network and ambient environment, profile, credential and
Git reads. Materialize the sealed selection in a fresh private directory.
Mount or expose only the approved runtime and those projected files. Hidden
paths and common agent instruction filenames are refused. Launch via exact
argv without shell evaluation, PATH resolution, inherited profiles or
credentials. The supplied environment contains fixed locale variables and
an empty PATH. Platform launchers may add their own process metadata. Verify
the actual child environment at qualification. Recheck the executable
identity at launch using an atomic or otherwise pinned runtime mechanism.
Use the host's process containment and operation ownership to enforce the
deadline and cancellation, cap stream bytes while reading, and stop and
verify the whole owned process tree before returning a capture.

A private working directory and CLI flags alone provide no confinement.
The tests run controlled recorders in cleaned-up temporary directories,
with a cooperative Python audit gate for the file canaries. They check the
projected view, exact environment, protocol framing, cancellation and
termination of the owned fixture child. This evidence covers the cooperative
recorders. An installed vendor CLI requires independently enforced host
confinement and separate qualification.

## Recovery

The host's `claim` atomically records an unknown outcome before any possible
launch, keyed by the original operation. An existing claim never launches
again. Its retained state tells the caller whether original host
reconciliation is required. A failed launch is distinguished from a
possible execution when the owner verifies that no process started.
Cancellation, timeout, an acknowledgement that arrives after the deadline,
unacceptable output and unconfirmed cleanup preserve the unknown hold.
Only the original owner can reconcile its retained evidence. Reuse the
operation ID across a replay, and preserve independent budget admission.
Projected success output and observed token counters are available through
the private result. The safe report contains fixed reasons and the operation
alias. Turn off the adapter to roll back and retain pending evidence for the
original product host.
