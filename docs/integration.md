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

The matrix shows named gaps for absent products, unsupported routes, missing
wheel pins, unbound proof rows and unobserved scenarios. A hold can also
reflect a measured regression, including a lost test obligation, privacy leak,
unsafe omission, changed paired input or replay effect. No improvement can
waive a hard gate. The summary records assigned and observed denominators,
correct and false holds, repairs and cost when measured. Cost includes index
work and failed cases. An unmeasured cell or a zero verified-success
denominator leaves the cost-per-success ratio unavailable.

Offline opt-in eligibility requires the five verified wheels, all four
product qualifications, the installed four-reader projection and complete
target rows with a measured gain. Declare unsupported routes in the product
proof so they appear as disabled gaps. An unsupported route listed as a
requested target holds the matrix. Live provider qualification requires its
own authorized evidence.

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
  --wheel "qa-sensei=$QA_WHEEL"
```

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
PYTHONDONTWRITEBYTECODE=1 python -B -m evaluation.integration.scenario --out "$SCENARIO_DIR"
```

After collecting each product owner's original `sensei.integration-proof/1`
bytes and paired `installed_offline` rows on the pinned builds and shared
projection, compose the evidence document, verify cross-product candidate
provenance, check measured regressions and render the redacted operator matrix:

```sh
PYTHONDONTWRITEBYTECODE=1 python -B -m evaluation.integration.compose \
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
without reserializing them, verifies that all four products share the same
`repositories` and `candidate` pins for every scenario (failing closed with
`cross_product_candidate_mismatch` if any candidate diverges), runs
`evaluation.integration.evaluate`, surfaces every measured regression, and
exits 0 only when the matrix is `eligible_for_offline_opt_in` with zero
measured regressions.
