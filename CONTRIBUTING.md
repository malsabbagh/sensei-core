# Working on Core

Keep imports offline and standalone. Products own authorization and execution.
Use synthetic inputs and safe failure codes. Keep private files out of fixtures.
Changes to Core must leave each product's workspace v1 format intact.

## Compatibility

Python requirements from the local origin/main snapshots at bootstrap follow.

| Product | Revision | Declared Python |
| --- | --- | --- |
| Manager | 8ebfba8170aa | >=3.11 |
| Code | ac7c0a39e5d0 | >=3.11,<3.15 |
| Review | c0c08c5a0832 | >=3.11 |
| QA | 8cfc9d0c788a | >=3.11 |

Core supports their intersection, 3.11 through 3.14. Older interpreters
and 3.15+ are outside this version's support. The matrix describes interpreter
constraints only. Product integration requires separate qualification.

## Offline workflow

Use a POSIX shell, Python in the supported range and uv with the pinned
setuptools available locally. No build frontend or backend is required at
runtime. With an empty cache, provide a pre-staged wheel directory using
`--no-index --find-links /path/to/wheels` on the setuptools installation.
Use a dedicated temporary environment outside the source tree.

```sh
envdir="$(mktemp -d)"
uv venv --offline --python python3.13 "$envdir/venv"
. "$envdir/venv/bin/activate"
export PYTHONDONTWRITEBYTECODE=1
uv pip install --offline setuptools==84.2.1
uv pip install --offline --no-build-isolation --no-deps -e .
python -m unittest discover -s tests
python scripts/smoke_wheel.py
git diff --check
deactivate
```

To focus on a story, append `-p 'test_f1.py'` to the discovery command,
substituting the relevant test file. Remove the dedicated temporary environment
and generated `src/sensei_core.egg-info` after use. The smoke script makes two
builds in separate temporary directories with a fixed timestamp, checks bytes
and compares package members byte for byte to the working files listed in
the Git index. Stage new source files before running the check. It installs
without an index into a clean environment and
runs outside the checkout with a minimal environment. The script cleans up on
exit. To produce a retained wheel, run `uv build --offline --no-build-isolation
--wheel` with the same active build environment.

## Inventory

* `src/sensei_core` supplies the package version, module entry point, CLI
  dispatch, and private root initialization. Only Python modules and JSON
  resources belong in the package alongside distribution metadata.
  Declare JSON resources explicitly in `pyproject.toml`.
* `tests/` contains standard-library unittest cases. `scripts/` holds local
  verification tools. Neither directory ships in the wheel.
* `contracts/` includes the v1 schema and vectors for all five outcomes.
  `config/` includes the immutable resolver and two synthetic inputs.
  `privacy/` contains the policy, report schema and labeled cases.
  `benchmark/` contains the history generator, request manifest, scoring
  key and output schema.
* `knowledge/` extracts pinned facts and stores disposable derived indexes.
  `context/` ranks and packs approved evidence. `artifacts/` provides
  independently validated snapshot exchange. `workspace/` reads existing
  workspace v1 exports. `providers/` resolves host-selected routes and
  `usage/` reconciles normalized observations and host budget decisions.
* `evaluation/` holds source-only conformance, comparison and replay tools, plus selector
  vectors. `docs/` explains operator behavior and experiment limitations.

The full suite and integrated smoke check require local Git for the synthetic
histories. To retain exactly the wheel tested in isolation, supply an existing
empty directory to `python scripts/smoke_wheel.py --output-dir DIRECTORY`.
An existing wheel is never overwritten.
