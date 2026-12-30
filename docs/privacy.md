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
python -m unittest discover -s tests -p "test_p1.py"
```

The second command expects children named `manager-sensei`, `code-sensei`,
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
assert report == {"version": "sensei.privacy-report/1",
                  "action": "mask", "categories": ["email"]}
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
| Pseudonymize | Labeled names, structured name fields, email addresses (including an explicit split-field pair), formatted North American phone numbers |
| Mask | Structured or English street addresses, SSN-shaped identifiers, bearer or recognized token prefixes, sensitive object keys and text assignments |
| Block | Private key headers, the synthetic proprietary code pattern `INTERNAL-AAA-0000`, restricted path components such as `.env`, `.git`, `.ssh`, `.aws` |

The closed `policy.schema.json` admits only v1 and per-category tightening.
Use `validate_policy` for decoded policy objects. `report.schema.json` allows
only fixed vocabulary for version, action and unique categories.
`validate_report` additionally checks canonical ordering. Reports omit
offsets, paths, free text, receipts, hashes, task identifiers, substrings,
placeholders and mappings. Validation diagnostics use fixed messages.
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
| Name | 3 / 1 | 1 / 0 | 3 / 0 | 3 / 0 | 3 / 0 | 3 / 0 | 2 / 1 | — |
| Address | 2 / 0 | 1 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | — |
| Email | 3 / 2 | 0 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 1 / 0 |
| Phone | 1 / 1 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | — |
| Identifier | 1 / 0 | 0 / 0 | 1 / 0 | 1 / 0 | 0 / 0 | 1 / 0 | 1 / 0 | — |
| Access token | 1 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | — |
| Private key | 1 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | — |
| Structured secret | 2 / 1 | 0 / 1 | 0 / 1 | 0 / 1 | 1 / 0 | 1 / 0 | 1 / 1 | — |
| Proprietary | 1 / 0 | 0 / 0 | 1 / 0 | 1 / 0 | 1 / 0 | 1 / 0 | 1 / 0 | — |
| Restricted path | 2 / 1 | 0 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | 2 / 0 | — |
| Total | 17 / 6 | 2 / 1 | 11 / 1 | 11 / 1 | 11 / 0 | 12 / 0 | 11 / 2 | 1 / 0 on email |

**Interpretation.** Core scores any proposed treatment on a sensitive case as
detection. Tests separately check the expected action and category. A peer
miss means at least one labeled literal marker survived in its transformed
JSON. Any change to a benign packet counts as a false positive. Marker removal
alone cannot establish correct treatment, safe dispatch or resistance to
reconstruction. Zero benign examples in a category means its false-positive
rate is unknown. Composed routes, product-level path controls, evaluator
decisions, live traffic and Presidio remain unverified.

Core missed an unlabeled name and a Spanish address. A benign environment
lookup resembled a password assignment. Name labels, key boundaries and
component boundaries limit broad matches. Local projectors treated a
two-word code title as a name. The invalid synthetic identifier also exposes
differences between shape matching and validity checks. Arbitrary splits,
obfuscation, other languages, encoded data and unseen proprietary formats
need independent coverage. Keep stricter field and path restrictions.

Core uses the standard library with no model. The optional whitespace-token
email recognizer used email-validator 2.4.0 (Unlicense, 75,995 Python source
bytes), idna 3.22 (BSD-3-Clause, 336,191) and dnspython 2.9.2 (ISC,
1,168,554). DNS deliverability was disabled. It recognized Unicode but missed
the split address. Source sizes exclude metadata, bytecode and runtime memory.
These small fixtures support regression checks only.
