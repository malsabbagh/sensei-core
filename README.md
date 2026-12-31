# Sensei Core

Local Python tools for independently released Sensei products. Core has no
runtime package dependencies, daemon, provider calls or automatic activation.

## Quick start

Use Python 3.11–3.14 and a locally supplied wheel. From an isolated environment run

```sh
python -m pip install --no-index --no-deps /path/to/sensei_core-0.1.0-py3-none-any.whl
sensei-core --version
sensei-core --help
sensei-core doctor --json
sensei-core init --dry-run --root "$(pwd -P)/operator-state"
```

Run the last command from a physical directory outside any source tree.
Inspect the result before omitting `--dry-run`. Supply exactly one root.
Repository marker names such as `.git` are reserved. On POSIX, init creates
only the final directory with mode 0700 subject to the operator's umask. Existing parents must be accessible and symlink-free.
An existing empty, private directory owned by the caller is unchanged.
A nonempty root, even one with settings, is refused. Paths containing parent
traversal or Git (including bare and linked worktrees), Mercurial or Subversion
markers are refused. Repositories without markers cannot be detected.
Dry runs inspect location and conflicts, creation may still fail on permissions.
On non-POSIX systems init refuses without writing. Help and doctor report local
information only. Use `PYTHONDONTWRITEBYTECODE=1` to suppress Python's own cache.

Exit 0 means success, 1 indicates a refusal or failed operation, and 2 indicates
invalid command syntax. To uninstall, use `python -m pip uninstall sensei-core`
in the same environment. Remove any operator-created empty root with `rmdir`
after verifying its path. Uninstallation never removes product settings or state.

See [the contributor guide](CONTRIBUTING.md) for offline development and checks.

## Operator guides

| Task | Entry point | What it checks |
| --- | --- | --- |
| [Validate v1 evidence](docs/contracts.md) | `sensei-core validate FILE --json` | Shape, capabilities, digests and declared status |
| [Explain a plan](docs/config.md) | `sensei-core config explain --json` | Effective restrictions, source categories and a redacted fingerprint |
| [Compare privacy behavior](docs/privacy.md) | `python evaluation/privacy/compare.py` from source | Synthetic matches and misses, with opt-in local peers |
| [Benchmark retrieval](docs/benchmark.md) | `python -m sensei_core.benchmark --split all` | Ten pinned histories, required evidence and expected holds. Requires local Git |

Core reports evidence and restrictions. Each product independently enforces
its permissions and makes its own decisions. Keep native privacy filters
enabled. The benchmark measures selection and reports static retry projections.
