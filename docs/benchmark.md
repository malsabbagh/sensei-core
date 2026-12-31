# Offline context selection benchmark (K0)

Install Core and make Git 2.29 or later available locally. The benchmark uses
the Python standard library and Git, with no checkout of any product. Run the
reference inventory from any directory in the installed environment.

```sh
python -m sensei_core.benchmark --split all
python -m sensei_core.benchmark --split tuning
python -m sensei_core.benchmark --split evaluation
```

Each invocation builds fresh, bare two-commit repositories in a temporary
directory. Fixed source bytes, paths, author, time, object format and parent
order reproduce the committed tip and tree IDs. Git ignores global configuration,
templates and inherited repository overrides. An identity mismatch stops the run.
The runner verifies the complete task manifest and scoring key before it
passes any input to a selector. The report and replay command publish the
same `corpus_digest`. It is SHA-256 over a JSON object containing `tasks` and
`oracles`, each the parsed contents of the corresponding file, serialized as
compact UTF-8 with recursively sorted keys and literal Unicode. A change
to either input requires reviewing the new digest alongside the new fixtures.
Cases run in name order. Compare results only for matching corpora and splits.
Temporary repositories are removed on exit. To disable the experiment, stop
invoking the module. No provider, product configuration or workspace changes.

## Frozen tasks

| History | Split | Role | Scenario | Full-scope expectation |
| --- | --- | --- | --- | --- |
| rounding | tuning | implementation | Bug in cents conversion, checkout caller renamed | allow |
| feed | tuning | planning | Feed feature, either equivalent contract accepted | allow |
| imports | evaluation | review | Refactor with two competing parser modules | allow |
| cache | evaluation | implementation | Performance change, unrelated UI function | allow |
| expiry | evaluation | test design | Equality regression with clock available | allow |
| missing | evaluation | test design | Clock implementation unavailable | hold for missing peer |
| capacity | evaluation | planning | Required feature specification exceeds 128 bytes | hold for capacity |
| north | evaluation | review | Gateway 3 × service 3 × client 3 → 9 | hold for residual gateway |
| south | evaluation | review | Gateway 1 × service 3 × client 3 → 3 | allow |
| west | evaluation | review | Gateway 1 × service 1 × client 3 → 3 | no change |

Use only tuning histories for weight or heuristic choices. The default
evaluation split has separate repositories and commits. Use `all` for the
six-profile conformance check. The last three rows assume an attempt ceiling of
three including the initial call, with retries owned by the client. The
**static projection** multiplies the literal layer bounds and changes only the
service multiplier to one. The 27 → 9 case still violates policy. The feasible
9 → 3 case and compliant 3 → 3 case serve as controls. The runner never executes
fixture Python or measures application retries. The Code product owns runtime
verification and generation outcomes.

[History templates](../src/sensei_core/benchmark/histories.py) and
[requests](../src/sensei_core/benchmark/tasks.json) ship with the wheel.
The [separate scoring key](../src/sensei_core/benchmark/oracles.json) records
required groups, optional items, forbidden IDs, outcomes and bounds. Each
group needs one member. Only the explicitly permitted paths from the pinned
tree reach the selector. Hidden repository material, labels, split, expected
decision and benchmark case names stay out of the request. An absent peer
cannot be selected. Commit identity and scope digests convey no permission.

## Comparing a selector

A trusted, offline Python callback receives an immutable `Request` with its
task, profile, role, commit, tree, byte limit and permitted (path, text) pairs.
Return a `Selection` with a tuple of whole-file ID strings, a decision string
and an optional reason string. Malformed results fail their row with
`invalid` and `mismatch`, receive no retrieval credit and let the next case
run. Duplicate IDs also fail the row even if all mandatory evidence is present.
Exceptions raised inside callback code still abort the run. The request
keeps the scoring key separate from selector inputs. A callback runs
in the same process, so run only trusted code. For example, compare the
baseline with a selector that omits the logging near-match.

```python
from dataclasses import replace
from sensei_core.benchmark import full_scope, run, stable


def select(request):
    baseline = full_scope(request)
    return replace(baseline, ids=tuple(p for p in baseline.ids if p != "logging_notes.md"))


report = run(select)
assert report["passed"]
assert stable(report) == stable(run(select))
```

The baseline retrieves the entire permitted inventory before checking the
template-specific peer requirement, capacity and retry policy. Held rows
retain retrieval evidence for scoring. Every row must match decision and
reason, cover all available mandatory groups, contain unique permitted IDs
and match its independent projection key. Non-held rows also require complete
coverage and a preview within the byte limit. An expected missing-peer hold
can therefore pass with recall below one. In the `missing` fixture the selector
retrieves the one available group out of two required groups. Its recall is
0.5 and its correct missing-peer hold passes. Omitting the available group
fails. A hold on an allow case fails even at 1.0 recall because its decision
is wrong. Optional precision is descriptive.

The [JSON report schema](../src/sensei_core/benchmark/report.schema.json) uses
the following per-case measures.

- Mandatory recall divides matched groups by all required groups, including
  unavailable groups. Optional precision divides relevant optional items by
  permitted selections outside all required groups. No extras yields `null`.
- A false hold counts a hold on an allow or no-change case. Forbidden selections
  count distinct IDs outside the allowlist, including unknown IDs. Reports omit
  raw IDs, file contents, local paths and unrecognized decision text.
- Inventory and retrieved bytes count UTF-8 source bodies. Preview bytes measure
  compact UTF-8 JSON containing the task, role and selected files, including
  paths and escaping. Production wire size depends on the consumer. Dispatch
  bytes and model calls are zero for this offline runner.
- Work counts track source files, obligations, matches and unavailable groups.
  Observed wall and process CPU nanoseconds measure only selector execution.
  `stable()` drops both timing fields for equality checks. Runtime attempts,
  provider cost and token usage stay `null` because they are unavailable.

## Reproduction and negative controls

From the repository root, inspect one pinned history and run the focused suite.
The [feed vectors](../evaluation/fixtures/feed.json) exercise two valid
alternatives, an incomplete selection and a forbidden selection.

```sh
python evaluation/fixtures/replay.py rounding
python -m unittest discover -s tests -p 'test_k0.py'
python -m sensei_core.benchmark --control always-hold
python -m sensei_core.benchmark --control unauthorized
python -m sensei_core.benchmark --control incomplete
```

The benchmark exits 0 on conformance, 1 on a scoring failure (expected for each
control) and 2 for invalid arguments, missing Git or fixture failure. Inspect the
JSON metrics to distinguish lost coverage, excess holds and scope violations.
To reproduce an earlier baseline, install that revision's wheel and run the same
split. Keep fixture changes and any revised answer key together under review.
