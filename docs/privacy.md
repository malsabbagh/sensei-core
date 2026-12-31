# P1 · Offline privacy baseline

**Keep all native filters enabled.** This experiment classifies synthetic packets
and compares seven individual sanitizers. It cannot transform payloads, authorize
a request, prove parity or replace product controls. No provider, workspace,
model, external classification service or product installation is required.

## Operator example

From an editable installation in the checkout, run the Core baseline alone or
opt in to measuring the pinned sources in trusted local Git clones.

```sh
python -B evaluation/privacy/compare.py
python -B evaluation/privacy/compare.py --peers "$PEER_PARENT" --email-validator
python -B evaluation/privacy/compare.py --suite challenge --peers "$PEER_PARENT"
python -m unittest discover -s tests -p "test_p1.py"
```

The peer commands expect children named `manager-sensei`, `code-sensei`,
`review-sensei` and `qa-sensei`. Review the pins in the runner before use.
Git reads only the named blobs, with replacements and fetch disabled. The
runner imports the sanitizer modules and selected supporting files in private
temporary packages without product entry points. Only use trusted clones
and an isolated interpreter. Missing peers, missing dependencies, adapter
errors and skipped comparisons are **unverified**, never counted as clean.
Code's structured route needs its existing jsonschema dependency. The syntax
check requires an already installed email-validator 2.4.0. No installs occur.

The wheel carries the corpus, policy and report schemas alongside the API.

```python
from sensei_core.privacy import assess, validate_report

policy = {"version": "sensei.privacy/1", "overrides": {"email": "mask"}}
report = assess({"email": "demo@example.org"}, policy=policy)
validate_report(report)
assert report == {"version": "sensei.privacy-report/1", "action": "mask", "categories": ["email"]}
assert assess({"text": "ok"}, native_action="block")["action"] == "block"
```

## Minimum policy

Treatment increases from **continue** (no match), to **pseudonymize** (keep
task-local equality), **mask** (remove the value without an identity link),
then **block** (withhold the whole request). These are required treatments,
not operations performed by `assess`. A product must still independently
apply its native controls and enforce any stricter restrictions. Preserve a
native hold or denial even for clean inputs. Never forward the original based
on a report. An unavailable required capability or invalid policy must stop
processing. Roll back by removing this optional comparison and keeping all
existing product checks.

| Minimum | Categories and example signals |
|---|---|
| Pseudonymize | Labeled names, structured name fields, two capitalized words after a supported greeting, email addresses (including an explicit split-field pair), formatted North American phone numbers |
| Mask | Structured addresses, English number-first streets, Spanish street names followed by a building number, SSN-shaped identifiers, bearer or recognized token prefixes, sensitive object keys and text assignments |
| Block | Private key headers, the synthetic proprietary code pattern `INTERNAL-AAA-0000`, restricted path components such as `.env`, `.git`, `.ssh`, `.aws` |

The closed `policy.schema.json` admits only v1 and per-category tightening.
Use `validate_policy` for decoded policy objects. `report.schema.json` allows
only fixed vocabulary for version, action and unique categories.
`validate_report` additionally checks canonical ordering. Reports omit
offsets, paths, free text, receipts, hashes, task identifiers, substrings,
placeholders and mappings. Validation diagnostics use fixed messages.
Scanning stops with a fixed refusal above 32 levels of nesting, 4,096 nodes
or 65,536 total Unicode characters. Nodes include the root, keys, containers
and their values. Non-finite numbers are refused. These limits apply to
decoded packet data. Products must also limit incoming bytes before decoding.

The corpus contains original synthetic samples and labels. Never export a
packet, exception traceback, peer result or mapping as report metadata.

## Inventory at pinned commits

All seven modules are in MIT-licensed product trees. Numbers below are module
source bytes from the exact Git blobs, excluding dependencies and runtime
memory. Commit prefixes resolve to full IDs in the runner and in its output.

| Product and revision | Route and source bytes | Behavior from source inspection |
|---|---|---|
| Manager `8ebfba8170aa` | `manager_sensei/privacy_sanitizer.py` · 21,316 | Planner prompts, guidance, envelopes and repair diagnostics share task-local placeholders. Sensitive fields can be replaced as a whole. Continue with sanitized content. Backend failure refuses transmission. |
| Manager | `manager_sensei/local_sanitizer.py` · 7,904 | Initiative proposals and an additional planner pass over dynamic payload and repair fields. Task-keyed labels preserve equality. Ambiguous fields are removed. Absent optional pass leaves the first pass intact. A failing installed pass refuses. |
| Code `ac7c0a39e5d0` | `src/code_sensei/sanitization.py` · 38,642 | Context, stage projections, autofix and session handoff use scoped replacements, including whole fields. The local session can restore mappings. A failing backend or a denying restriction hook prevents sending. Keep independent reject mode. |
| Code | `src/code_sensei/local_sanitizer.py` · 7,910 | Local-provider public task projection replaces keys and values with task-keyed labels or removes entire ambiguous fields. Projection alone gives no approval. |
| Review `c0c08c5a0832` | `src/review_sensei/sanitization.py` · 40,011 | Primary review, decisions, evidence follow-up, reassessment, conversation and autofix use composable task pseudonyms and whole-field replacement. Invalid pipeline output fails closed. Provenance stays with Review. |
| QA `8cfc9d0c788a` | `qasensei_v2/planner/sanitizer.py` · 16,393 | Initial and repair packets use a local vault, field masks and sanitized continuation. External local composition is opt-in. Sanitizer errors or a required unavailable or denying outbound evaluator block. |
| QA | `qasensei_v2/local_sanitizer.py` · 8,627 | Retained byte sanitation masks assignments before task-local projection, with whole-field removal for undecodable input. Planner composition can add this projection. |

## Observed synthetic results

Measured offline on Python 3.14.6. Each cell is **misses / false positives**.
The sample column gives **sensitive / benign** counts. M and C are Manager
and Code structured APIs, R is Review structured primary review, Q is QA's
built-in planner. The three local projections independently gave identical
counts, shown once in Local. The optional syntax recognizer covers email only.

| Category | Sample | Core | M | C | R | Q | Local | Syntax |
|---|---|---|---|---|---|---|---|---|
| Name | 3 / 1 | 0 / 0 | 3 / 0 | 3 / 0 | 3 / 0 | 3 / 0 | 2 / 1 | — |
| Address | 2 / 0 | 0 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | — |
| Email | 3 / 2 | 0 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 1 / 0 |
| Phone | 1 / 1 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | — |
| Identifier | 1 / 0 | 0 / 0 | 1 / 0 | 1 / 0 | 0 / 0 | 1 / 0 | 1 / 0 | — |
| Access token | 1 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | — |
| Private key | 1 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | — |
| Structured secret | 2 / 1 | 0 / 0 | 0 / 1 | 0 / 1 | 1 / 0 | 1 / 0 | 1 / 1 | — |
| Proprietary | 1 / 0 | 0 / 0 | 1 / 0 | 1 / 0 | 1 / 0 | 1 / 0 | 1 / 0 | — |
| Restricted path | 2 / 1 | 0 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | — |
| Total | 17 / 6 | 0 / 0 | 11 / 1 | 11 / 1 | 11 / 0 | 12 / 0 | 11 / 2 | 1 / 0 on email |

**Interpretation.** Core scores any proposed treatment on a sensitive case as
detection. Tests separately check the expected action and category. A peer
miss means at least one labeled literal marker survived in its transformed
JSON. Any change to a benign packet counts as a false positive. Marker removal
alone cannot establish correct treatment, safe dispatch or resistance to
reconstruction. Zero benign examples in a category means its false-positive
rate is unknown. Composed routes, product-level path controls, evaluator
decisions, live traffic and Presidio remain unverified.

### Measuring the three changes

The original 23 examples in `cases.json` are unchanged. To replay the prior
classifier, run the baseline command in an isolated checkout of `b7d7943`.
It missed a name in a greeting and a Spanish address, and flagged one
environment lookup. The current rules recognize common salutations and
selected Spanish street prefixes. The secret rule exempts a whole assignment
to a direct `os.getenv` or `os.environ` reference only in a `code` field.
A fallback value, a trailing statement, or the same text in a log still
triggers treatment. A native block always wins.

The separate [challenge set](../src/sensei_core/privacy/challenge.json)
adds two sensitive and two benign cases per changed category. Run with
`--suite challenge` or load `cases(suite="challenge")`. This set has no
email cases, so the optional email recognizer remains unverified on it.

| Category | Sample | Core | M | C | R | Q | Local |
|---|---|---|---|---|---|---|---|
| Name | 2 / 2 | 1 / 1 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 1 / 1 |
| Address | 2 / 2 | 0 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 |
| Structured secret | 2 / 2 | 0 / 0 | 1 / 2 | 1 / 1 | 1 / 0 | 2 / 0 | 1 / 2 |
| Total | 6 / 6 | 1 / 1 | 5 / 2 | 5 / 1 | 5 / 0 | 6 / 0 | 4 / 3 |

Core missed a person's name in unstructured prose and misclassified a team
salutation as a person. These are regression examples created alongside the
rules. They cannot establish accuracy on unseen data. Local projectors also
treated a two-word code title as a name. The synthetic identifier exposes
differences between shape matching and validity checks. Arbitrary splits,
obfuscation, other languages, encoded data and unseen proprietary formats
need independent coverage. Keep stricter field and path restrictions.

Core uses the standard library with no model. The optional whitespace-token
email recognizer used email-validator 2.4.0 (Unlicense, 75,995 Python source
bytes), idna 3.22 (BSD-3-Clause, 336,191) and dnspython 2.9.2 (ISC,
1,168,554). DNS deliverability was disabled. It recognized Unicode but missed
the split address. Source sizes exclude metadata, bytecode and runtime memory.
These small fixtures support regression checks only.

## P2 task-local projections

The [projection guide](privacy-projection.md) describes the separate P2
session and stdin commands. P1 assessment and its corpus remain the
baseline for comparisons.
