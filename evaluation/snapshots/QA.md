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
Retry ownership and jitter remain unverified. Temporary inputs, installed
fixtures and native captures are removed following each control pair.
