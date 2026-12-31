# Offline QA retry pilot

Use an isolated interpreter with Core and QA installed, plus the Python
`venv`, `ensurepip` and `pip` modules required by QA's installed-package
profile. Git must be available on PATH. The script takes no arguments.

```sh
python -I -B /absolute/path/to/evaluation/snapshots/qa_pilot.py
```

The witness builds original synthetic gateway, service and client wheels
from fresh Git fixtures before each control pair. It supplies the installed
QA probe with a hash-pinned lock, separate build receipts and a pinned
subject. QA performs the fixture install through its native offline
runner and validates the observed attempts against its own frozen checks.
Core creates the snapshots and QA admits them under the supplied grant.

The service-only control expects 27 to 9 attempts, with both runs above the
three-attempt ceiling. Its candidate snapshot omits the gateway dependency.
QA reports the missing edge and still runs all required checks. The second
control expects 9 to 3, and a rebuild of the same fixture expects 3 to 3.
Each run checks the original final error and a successful first attempt.
Revoking an allowed source path holds the candidate with zero subprocess
launches during that preflight.

The script emits one JSON report. A nonzero exit means a required check or
its evidence was unavailable or differed from its expectation. Reports
contain measured attempts, outcomes, redacted receipt digests and declared
limitations. The fixture counts cover these synthetic retry layers.
Runtime ownership evidence depends on the installed QA probe. Jitter is
outside these controls. Temporary inputs, installed
fixtures and native captures are removed following each control pair.

## Cross-product checks on the measured candidate

With all five product and Core wheels installed, include the shared
candidate check.

```sh
python -I -B /absolute/path/to/evaluation/snapshots/qa_pilot.py --qualify-shared-candidate
```

The first service-only candidate supplies all of the reported source pins
and wheel build receipts. Core extracts only source-supported symbols
from that candidate and the four native readers verify the same snapshot
bytes. Each reader holds a revoked service path, an absent gateway root
and a grant carrying the baseline revisions. Each product's native
decision uses its own policy pins. QA uses a snapshot without the gateway
or asserted callback edges, and still checks all three mandatory
obligations against the original hashed wheels and probe.

Trace support varies by product. Review independently retains the gateway
as required source and reports an unknown static bound for the callback
program. Code holds when its native validation requires a proven Review
bound. Manager holds without independently bound per-layer retry
observations. QA independently observes nine downstream attempts and
fails the ceiling. A QA build that exposes runtime ownership reports
that observed result. Jitter is outside this check's three-obligation
budget.

The shared candidate evidence links the product holds and QA measurement
to one source vector. The separate static retry fixture independently
checks numeric bounds on statically chained source. The numeric static
join and rollout remain held.
