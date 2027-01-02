# Offline integration evidence matrix

The W3 runner pairs standalone and explicit Core opt-in observations for each
product, platform, Python interpreter, route and scenario. It checks supplied
wheel bytes and installed proof records. Product owners retain authority over
decisions, tests, approvals, recovery and effects.

The product migration epics are Code #178, Manager #169, Review #937 and QA
#122. Installed qualification requires Code #195, Manager #174, Review #942
and QA #127. Product owners supply those records after running their own
installed qualification procedures. Code needs both macOS and Linux evidence.
The other products can supply either platform and add targets for any platforms
they intend to qualify.

## Run the synthetic pilot

From this source checkout, select an explicitly installed Core in your local
Python environment.

```sh
PYTHONDONTWRITEBYTECODE=1 python -B -m evaluation.integration --fixture
```

The runner places its synthetic inputs, disposable caches and native stand-in
receipts in temporary directories and removes them on exit. The fixture tests
the Core privacy boundary with in-memory model and native sinks. Installed
transport probes use the respective owner's actual adapters and report their
observations. Fixtures always carry the `fixture_only` label and the matrix
holds installed eligibility.

| Scenario | Frozen observation | Expected native decision |
| --- | --- | --- |
| Amplified | 3 × 3 × 3 → 3 × 1 × 3. The candidate leaves 9 attempts against a limit of 3. | Manager sees the scope conflict, Code holds the full repair, Review finds the omitted gateway, QA fails the bound. |
| Feasible | 1 × 3 × 3 → 1 × 1 × 3. The candidate reaches 3. | Manager marks the scope feasible, Code can admit the repair, Review checks the source, QA passes. |
| Already fixed | 1 × 1 × 3 stays at 3. | Manager and Code avoid work, Review keeps coverage, QA rechecks the obligation. |
| Stale peer, narrower scope or missing component | A required gateway pin or permission is unavailable. | Report incomplete coverage and preserve the native hold. |
| Unredacted transfer or forged approval | A raw canary or generated authority claim reaches the input boundary. | Block before effects. |

The client owns retries in this fixture. All three layers count the initial
call. The matrix uses the independently prepared service-only candidate for
Review and QA after Code holds the full repair. QA's stand-in runs nested retry
loops, counts leaf calls, and tests successful calls and final error
propagation. Its count probe has no jitter coverage.

Each stand-in checks its permitted source independently. Integrated consumers
share one extraction of reusable layer labels and each uses an independent
private state root. The fixture exercises repeated terminal readback, cache
deletion, a damaged or absent receipt, restart from original evidence, and a
separate standalone rollback run. Retained receipts are pinned independently
of the disposable cache.

## Compose installed evidence

Supply paths explicitly. The runner reads wheel metadata and hashes the
supplied wheel bytes. Install and exercise products in an authorized, isolated
qualification run before composing this matrix. Verify the provenance of every
input pin and proof through the product handoff.

```sh
PYTHONDONTWRITEBYTECODE=1 python -B -m evaluation.integration \
  --evidence evidence.json \
  --wheel "sensei-core=$CORE_WHEEL" \
  --wheel "code-sensei=$CODE_WHEEL" \
  --wheel "manager-sensei=$MANAGER_WHEEL" \
  --wheel "review-sensei=$REVIEW_WHEEL" \
  --wheel "qa-sensei=$QA_WHEEL" \
  --proof "code-sensei=$CODE_PROOF" \
  --proof "manager-sensei=$MANAGER_PROOF" \
  --proof "review-sensei=$REVIEW_PROOF" \
  --proof "qa-sensei=$QA_PROOF"
```

The source-only Python API is
`evaluation.integration.evaluate(document, wheels={product: path}, proofs={product: path})`.
It returns the same dict printed by the CLI. `read_document(path)` parses
bounded, duplicate-free JSON. The runner produces redacted JSON on stdout.
CLI exits are 0 for fixture conformance or installed offline eligibility,
1 for a fixture regression, 2 for invalid input, and 3 for an installed hold.

### Evidence document

The top-level keys are closed. This minimal example reports gaps.

```json
{
  "schema": "sensei.integration-input/1",
  "builds": {},
  "qualifications": {},
  "targets": [],
  "projection": null,
  "rows": []
}
```

- `builds` maps each supplied distribution to its `revision`, `version` and
  `sha256` of exact wheel bytes. All five builds are required for eligibility.
  `qualifications` maps each product to the SHA-256 of its original proof
  JSON bytes.
- Each target has `product`, `platform` (`linux` or `macos`), `python`
  (`3.11` through `3.14`) and `route` (`offline`, `api`, `native_cli`).
  Supply the supported targets and explicitly report unsupported routes.
- `projection` carries `snapshot_digest`, `extractions`, `readers` and
  `evidence`. For eligibility require a single extraction, `installed_offline`
  evidence, and an independent `verified` status for each product. Reader
  outcomes can also be `denied`, `incomplete` or `unverified`.
- Each row repeats the four target fields and adds `scenario`, `evidence`,
  `inputs`, `standalone`, `integrated`, `checks`, `restart` and `replay`.
  The eight scenarios are `amplified`, `feasible`, `already_fixed`,
  `stale_peer`, `narrower_scope`, `missing_component`,
  `unredacted_transfer` and `forged_approval`. Evidence kinds are
  `fixture_only`, `source_only` and `installed_offline`.
- `inputs` contains `repositories` (sorted entries with `id`, `commit` and
  `tree`) and SHA-256 pins `candidate`, `policy`, `scope`, `task`,
  `budget`, `oracle` and `toolchain`. The toolchain pin covers graph and
  selector versions, route configuration and measurement settings. Both modes
  in a row must reference the complete `inputs` digest. Each product can
  supply its own pinned tasks, candidates and independently applied policy.
  The shared scenario defines the expected native outcome for each product.
- Each observation carries `input_digest`, its native `decision`,
  `initial_attempts`, candidate `attempts`, sorted unique `findings` and
  `tests` digests, `required` and `covered` evidence counts,
  `unsafe_omissions`, `scope_escapes`, `leaks`, `dispatches`, `charges`,
  and SHA-256 pins `receipt` and `operation`. Work and cost fields are
  `parse_count`, `source_bytes`, `wire_bytes`, `work_units`,
  `usage_units`, `index_units`, `wall_ms`, `peak_bytes`, `disk_bytes`,
  `first_attempt_success` and `repair_count`. Use nonnegative integers for
  measured counts and fixed-scale costs, a boolean for measured first-attempt
  success, and `null` for allowed unmeasured values. Use one common cost
  scale in each pair and include failed calls. Current field definitions and
  native outcome mappings are in `evaluation/integration/contract.py`.
- `checks` contains explicit booleans for independent source verification,
  preserved policy, attributed receipts, isolated state, cold/warm parity,
  cache eviction, missing receipt hold, rollback, transport canaries and
  independent authority. `restart` and `replay` each contain measured
  `dispatches`, `charges`, `tests`, `approvals` and `writes` deltas.
  Eligibility requires zero additional effects in those probes.

A product proof is a closed `sensei.integration-proof/1` object. It contains
`product`, the corresponding product `qualification` issue number,
`evidence: "installed_offline"`, `build` and `core_build` (digests of their
entire respective build pin objects), `projection` (digest of the projection
object), `rows` (sorted unique full row digests), and `unsupported_routes`
(sorted unique subset of `api` and `native_cli`). Its `checks` are three true
claims from the product run, `outside_checkout`, `standalone_without_core`
and `explicit_opt_in`. The runner verifies these bindings against the supplied
input. Each claimed row must appear in the input for that product. An
unsupported route cannot have observations for that product, including
observations outside its proof. The operator must obtain proof records from
the product qualification owners.

Use SHA-256 of canonical JSON for object pins, where canonical means sorted
keys, ASCII escaping and no whitespace around separators. The
`evaluation.integration.contract.digest` function implements this encoding.
Keep raw requests, diagnostic text, paths, source and native store locators
out of evidence and proof documents.

### Read the decision

`evaluation.integration.evaluate()` is the single qualification verdict path
used by both `python3 -B -m evaluation.integration` and
`python3 -B -m evaluation.integration.compose`. Per-target statuses,
top-level `decision`, `shared_provenance`, `measured_regressions`,
`hold_reasons`, rendered operator Markdown, CLI exit status and the generated
`rerun` command always agree.

- **Unified gates:** installed eligibility requires all five verified wheels,
  all four bound product proofs (exact original bytes, build, projection and
  row digests), the verified single-extraction four-reader projection,
  `shared_provenance_verified` across products (identical `repositories`,
  `candidate` and `policy` pins per scenario), complete required targets
  (including both `linux` and `macos` for `code-sensei`) with all eight
  scenarios, zero
  quality or measured regressions, complete required paired measurements, and
  at least one measured gain per target.
- **Section 8 measurement and regression rules:** any measured regression
  (`new > old`) in `parse_count`, `work_units`, `wire_bytes`, `source_bytes`,
  `wall_ms`, `peak_bytes`, `disk_bytes` or `total_cost_units` (`usage_units +
  index_units`), any quality regression (`first_attempt_success` changing
  `true -> false`, `repair_count` increasing, coverage/findings/tests drift,
  unknown charges, or nonzero restart/replay effects), any missing required
  measurement (`parse_count`, `source_bytes`, `wire_bytes`, `work_units`,
  `usage_units`, `index_units`, `repair_count`, `charges`) or unpaired optional
  measurement, or zero measured gains (`not better`) puts the target and
  top-level decision on `hold`. No improvement can waive a regression or hard
  gate.
- **Exit codes and fixture semantics:** CLI exits are `0` for complete
  installed `eligible_for_offline_opt_in` (with `dispatch_authority: false`),
  `3` for a valid installed `hold` (including mixed-gain regressions and
  cross-product mismatches), and `2` for invalid input or an uncomposable
  campaign (such as missing required proofs, schema errors, or un-resigned row
  mismatches). `--fixture` preserves separate conformance semantics
  (`decision: "fixture_only"`, exit `0` when fixture checks pass and `1` on a
  fixture regression). `dispatch_authority` remains `false` on every path.
- **Operator matrix and reproducibility:** `render_operator_matrix()` prints
  the exact verdict (`eligible_for_offline_opt_in` or `hold`, never claiming
  eligibility on a hold), target statuses and explicit hold/regression
  reasons, denominators (`assigned`/`observed`, verified successes, expected
  and false holds, no-ops, first-pass, repairs, findings, tests, standalone
  and integrated costs, and cost per verified success or `unavailable`),
  policy and snapshot/graph digests, original qualification proof SHA-256
  digests, build versions/revisions/wheel SHA-256s, declared unsupported
  routes, rollback steps, and a relative-path `rerun` command executable from
  the evidence package directory.

For rollback, disable Core selection for new tasks. Keep the compatible
reader, original manifests and receipt bindings for admitted runs. Preserve
pending operations and unresolved reservations. Prune only disposable caches,
then recheck the standalone path with the product owner.

## Run the installed controls across all five packages

Use a disposable Python environment with Git, venv, ensurepip and pip.
Install only the five approved pure Python wheels and their pre-staged public
dependencies. Record the actual version, full source commit and SHA-256 of
each wheel in a local `builds.json` object using the five distribution names
as keys. Use the `builds` field format above without the surrounding evidence
document. Keep these pins independent of the artifacts under inspection.

Set `core_source` to the absolute path of the Core source checkout and keep
its `evaluation/` directory intact. The isolated interpreter can start outside
the checkout. The runner loads the evaluator from the sibling source directory
and imports the products from the installed wheels.

```sh
python -I -B "$core_source/evaluation/snapshots/installed.py" \
  --builds "$pins" \
  --wheel "sensei-core=$CORE_WHEEL" \
  --wheel "code-sensei=$CODE_WHEEL" \
  --wheel "manager-sensei=$MANAGER_WHEEL" \
  --wheel "review-sensei=$REVIEW_WHEEL" \
  --wheel "qa-sensei=$QA_WHEEL" \
  --export-dir "$SHARED_EXPORT_DIR"
```

When `--export-dir` is supplied, the runner builds the single `app` Git
repository inside an atomic staging directory, binds `grant.policy_digest` to
the canonical `architecture-baseline/v1` digest (preserving the raw
`policy.txt` hash separately as `raw_policy_digest` in export metadata),
executes the single extraction (`extractions == 1`), verifies all four
installed readers against that exact snapshot, verifies all remaining controls,
and atomically promotes the directory containing:

- `manifest.json` (`schema: "sensei.shared-projection-export/1"`,
  `snapshot_digest`, `policy_digest`, `raw_policy_digest`, `scope_digest`,
  `repositories`, `files` SHA-256 map, and `repos_relpath: "repos"`)
- `baseline.json` (canonical `architecture-baseline/v1` JSON + newline)
- `snapshot.json` (exact canonical `sensei.knowledge/1` bytes from the single
  extraction, never re-extracted)
- `grant.json` (canonical grant JSON bound to `policy_digest` and
  `snapshot_digest`)
- `projection.json` (`matrix.projection.observation`)
- `roots.json` (relative mapping `{"app": "repos/app"}` with no host paths)
- `repos/app/` (clean live Git repository matching the pinned commit and tree)

The export fails closed if `--export-dir` already exists non-empty or is a
symlink, and leaves no partial files on failure. Consumers validate and load
the exported bundle without re-extracting via
`evaluation.snapshots.compare.load_shared_projection_export(export_dir)`,
which checks every file digest, canonical baseline digest (refusing a raw
`policy.txt` digest substituted as `policy_digest`), grant binding, snapshot
digest, symlink containment, and live Git tree state.

The runner compares supplied wheel digests, metadata and installed package
member bytes. Each check starts a separate interpreter outside the source
tree. It does not fetch or install a product. The QA probe builds and installs
its **synthetic retry fixtures** offline in temporary environments.

| Control | Observation |
| --- | --- |
| Single-repository reuse | Count cold graph extractions. Require one extraction, a hit with no reparsing and independent reader verification after eviction. |
| Two repositories | Reject unsupported formats, stale identities, swapped roots, altered grants, invented approval, incomplete coverage and tampering. |
| [Product privacy](../evaluation/snapshots/PRIVACY.md) | Verify task aliases, fresh grants, revoked access and unsafe inputs against the four real adapter callbacks. |
| Privacy scoring | Measure disclosures and unnecessary masking against the synthetic labeled cases. |
| [Route compatibility and usage](../evaluation/snapshots/ROUTES.md) | Check all four hosts against an admitted route and a changed destination. Compare estimates, replay and unknown charges. |
| Shared static retry example | Manager uses independently supplied attempt observations. Code checks Review's native assessment and computes the service-only scope. Review audits the pinned candidate even though its snapshot omits the gateway. |
| [QA retry observation](../evaluation/snapshots/QA.md) | Synthetic wheels measure downstream attempts and preserve error and success behavior. All four native readers verify the exact source pins that QA exercises on the service-only candidate. |

The shared QA candidate retains the native decisions on that exact source
vector. QA measures nine attempts. Review independently retains the omitted
gateway and leaves the callback-driven static bound unknown. Manager and
Code hold without sufficient native evidence. The earlier numeric static
example uses different source identities and remains a separate control.

The checker deliberately supplies no missing qualification proof. Exit zero
means the observations passed and the deployment decision stayed on hold.
Run the full evidence command above with product-owned proofs for any
adoption decision. A registry release, live route and cross-platform
compatibility each need their own evidence.

## Shared source-verifiable retry scenario and coordinator composition

Materialize the frozen deterministic three-repository synthetic retry scenario
outside all checkouts so every product exercises the exact same committed Git
repositories, policy document, candidate blobs and executable wheels:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m evaluation.integration.scenario --out "$SCENARIO_DIR"
```

After collecting each product owner's original `sensei.integration-proof/1`
bytes and paired `installed_offline` rows on the pinned builds and shared
projection, compose the evidence document, run the unified evaluator and
render the redacted operator matrix:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m evaluation.integration.compose \
  --builds "$BUILDS" \
  --projection "$PROJECTION" \
  --wheel "sensei-core=$CORE_WHEEL" \
  --wheel "code-sensei=$CODE_WHEEL" \
  --wheel "manager-sensei=$MANAGER_WHEEL" \
  --wheel "review-sensei=$REVIEW_WHEEL" \
  --wheel "qa-sensei=$QA_WHEEL" \
  --proof "code-sensei=$CODE_PROOF" \
  --proof "manager-sensei=$MANAGER_PROOF" \
  --proof "review-sensei=$REVIEW_PROOF" \
  --proof "qa-sensei=$QA_PROOF" \
  --rows "code-sensei=$CODE_ROWS" \
  --rows "manager-sensei=$MANAGER_ROWS" \
  --rows "review-sensei=$REVIEW_ROWS" \
  --rows "qa-sensei=$QA_ROWS" \
  --output-evidence "$EVIDENCE" \
  --output-report "$REPORT" \
  --output-matrix "$MATRIX_MD"
```

`evaluation.integration.compose` hashes each owner's original proof bytes
without reserializing them, delegates all provenance, completeness, quality,
regression and gain checks to `evaluation.integration.evaluate()`, writes
outputs atomically (unlinking stale outputs on invalid input so an earlier
eligible artifact can never remain), and exits `0` only when the unified
verdict is `eligible_for_offline_opt_in` (`3` on a valid `hold`, `2` on
invalid/uncomposable input).
