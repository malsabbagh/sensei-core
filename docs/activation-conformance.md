# E2E Activation Conformance (`EN-05`, `EN-06`, `EN-07`, `EN-08`)

`evaluation.activation` provides a standalone, black-box conformance evaluator
and summary renderer for cross-product Sensei Core activation campaigns. It is
independent of the closed `evaluation.integration` W3 paired comparison format
and requires zero sibling product checkouts in public `sensei-core` CI.

## Scope

| Suite | Issue | Verified Guarantees |
| --- | --- | --- |
| **EN-05** | `sensei-core#44` | All 32 product × activation-case rows (`S0`, `S1`, `P0`, `P1`, `E0`, `E1`, `E2`, `R0` × 4 products), CLI + typed library parity, `sensei_core` never imported in `S0`/`S1`, zero side effects in `P0`/`P1`/`E1`, explicit platform holds (Code Linux vs macOS), and build-digest pinning. |
| **EN-06** | `sensei-core#43` | Final protection and route-by-sink boundary matrix across all 4 runtimes (with Review and Decision separated and QA retry-impact strictly offline), 9 isolated mutation controls per product, positive observer controls, and explicit refusal of opaque native CLIs, live providers, and unverified hosted writers. |
| **EN-07** | `sensei-core#45` | One-use intent and budget reservation before sends, single settlement (including billable failures), strict separation of `known` vs `unknown` spend (unknown spend is never silently zero-filled), before/after counters with zero terminal-replay and fresh-restart deltas, cross-task isolation, rollback preservation, and explicit reconciliation steps for unresolved states. |
| **EN-08** | `sensei-core#46` | 5-distribution wheel/sdist SHA-256 reconciliation, clean Core-absent and Core-present installs, upgrades from older versions, rejection of same-version incompatible builds (including `sensei-core 0.1.0` missing hooks and `review-sensei 0.9.12` pre-adapter wheels), trusted-host CI/hosted wiring guards, staged offline pilot rollout, per-workflow rollback, and explicit separation of W3, QA R6, Code Linux, live-provider, and hosted-publication gates. |

## Running the Conformance CLI

From any clean directory with `sensei-core` on `PYTHONPATH`:

```sh
# 1. Self-contained synthetic CI fixture + all 13 negative controls
python3.14 -B -m evaluation.activation \
  --fixture \
  --run-controls \
  --out-manifest activation-manifest.json \
  --out-summary activation-summary.md

# 2. Evaluate a real 5-wheel installed campaign input and verify wheel bytes
python3.14 -B -m evaluation.activation \
  --input campaign-input.json \
  --wheel sensei-core=/path/to/sensei_core-0.1.0-py3-none-any.whl \
  --wheel code-sensei=/path/to/code_sensei-0.1.0a1-py3-none-any.whl \
  --wheel manager-sensei=/path/to/manager_sensei-0.1.0a1-py3-none-any.whl \
  --wheel review-sensei=/path/to/review_sensei-0.9.12-py3-none-any.whl \
  --wheel qa-sensei=/path/to/qa_sensei-0.1.0a2-py3-none-any.whl \
  --run-controls \
  --out-manifest activation-manifest.json \
  --out-summary activation-summary.md
```

### Conformance CLI Exit Codes (`python3.14 -B -m evaluation.activation`)

The `evaluation.activation` conformance evaluator uses the following exit codes
(distinct from the individual product launcher CLIs documented below):

| Exit | Decision | Meaning |
| ---: | --- | --- |
| `0` | `ready_for_offline_pilot` | Zero integrity violations and zero blocking platform/pre-merge holds (live providers and hosted publication remain explicitly held separately). |
| `3` | `held_offline_pilot_candidate` | Zero integrity violations, while explicit pre-merge candidate or external/platform holds (such as Code Linux runner leg, QA R6 independent approval, or pre-merge PRs) remain open. |
| `2` | `invalid` | Malformed input, redaction/secret hygiene violation, wheel byte mismatch, missing/duplicate case, CLI/host parity failure, zero-filled unknown spend, disabled observer, nonzero replay delta, missing rollback, or failed negative control. No output files are written on exit `2`. |

## Release Pin Guidance & Same-Version Collision Protection

Version strings alone (for example `sensei-core==0.1.0` or `review-sensei==0.9.12`)
are insufficient to identify an enablement-capable artifact:

1. Always pin every distribution by **exact release version, source revision, and wheel SHA-256** (and `capability_digest` for `sensei-core`).
2. Before enabling any workflow, verify compatibility via `--core-explain --json` from the target isolated environment outside source checkouts.
3. On a same-version wrong build lacking required hooks or matching `capability_digest`, **product launcher CLIs** (`code-sensei`, `manager-sensei`, `review-sensei`, `qa-sensei`) must hold with `reason_code="incompatible_build"` and product-launcher exit `1` before any side effect; when validating a campaign manifest, the **`evaluation.activation` conformance CLI** exits `2` (`invalid`) if a campaign fails to reject same-version incompatible builds (or `0`/`3` when the rejection is verified).

## Staged Offline Pilot Rollout & Per-Workflow Rollback

1. Stage the five verified wheels in an offline wheelhouse and verify each SHA-256 against the frozen build inventory.
2. Install into isolated environments outside all repositories; verify `S0`/`S1` standalone behavior without Core imports.
3. Run `--core-explain --json` and `--core-mode preview` before enabling any workflow on pinned offline/loopback inputs.
4. Keep live external providers, opaque native CLIs, and hosted publication disabled until separately authorized and qualified.
5. **Per-workflow rollback:** omit `--core-profile`/`--core-mode` (or pass `--core-mode standalone`) for new work in the target workflow. Previously admitted enabled operations retain their original grant, protection, checkpoints, and native journals (`admitted_downgrade_forbidden` blocks downgrading an already-admitted protected job).
