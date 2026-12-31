# Installed Code qualification on Linux

The **Installed Code qualification (Linux)** pull request workflow runs on
`ubuntu-24.04` with Python 3.14.10. It verifies the exact Core pull request
head and the public Code revision in `CODE_REVISION`. Advance that pin in
`.github/workflows/installed-code-linux.yml` when reviewing a new Code
candidate. Both checkouts use read-only access and leave no persisted
credentials.

The runner downloads public wheels with hashes from Code's
`requirements-dev.lock` and the Core runner's
`scripts/installed-ci-tools.lock` before building either product. The locks
give Code setuptools 84.0.0 and give Core setuptools 84.2.1 with uv 0.10.10.
The builds use separate environments and the staged wheelhouse. The Linux
network namespace has no external interfaces. The runner drops back to
the invoking user before it runs repository code.

The job runs the Core unit suite with the built Core wheel, then passes both
built wheels, their SHA-256 digests, and their exact source revisions to
Code's `evaluation.context_qualification`. The job summary shows only
source pins, wheel hashes, regression counts and selected numeric metrics.
A missing report, baseline mismatch, scope escape, or comparison regression
fails the job. Unknown simulated spend appears as unavailable.

A passing job supplies the Linux paired-wheel observation for Code #195.
The W3 matrix still needs the other product proofs and any applicable
platform and live-provider evidence. The workflow has no publishing step.

To reproduce the build and comparison once the two repositories and
hash-locked wheel archives are staged, run the following on Linux with
Python 3.14.10.

```sh
python -I -B scripts/qualify_code_pair.py \
  --core "$CORE_CHECKOUT" --core-revision "$CORE_REVISION" \
  --code "$CODE_CHECKOUT" --code-revision "$CODE_REVISION" \
  --wheelhouse "$WHEELHOUSE"
```

Run the command inside a network-disabled environment to reproduce the CI
isolation. The script accepts wheel archives from a local directory, uses
offline installs, and removes its temporary environments on exit.
