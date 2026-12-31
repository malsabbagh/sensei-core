# Inspect workspace v1 exports

Core reads the workspace root, a selected run manifest and a selected
checkpoint envelope. A verified result covers the local export and its
referenced immutable evidence bytes. The owning product controls current state, access,
approvals, recovery, and any external effect.

Workspace v1 follows the Manager contract in
`docs/checkpoint-workspace-v1.md` and `schemas/workspace-v1/`.
The reference revision is `0672de7f834b364fae8ab26091715983de0ebf8f`.
The SHA-256 of `fixtures/workspace-v1/MANIFEST.json` at that revision is
`5af54ac7cc1795439a9379892eb1add813ba78fc6784bcf37a017dd4b5ebb3dd`.

## Operator example

Inspect the configured
root and the presence of the four product directories. Select a product and
run namespace to check a manifest and see whether its status cache is present.

```sh
sensei-core workspace inspect --sensei-dir "$SENSEI_DIR"

sensei-core workspace inspect --sensei-dir "$SENSEI_DIR" \
  --product manager-sensei --run-namespace "$RUN_NAMESPACE"

sensei-core checkpoint verify --sensei-dir "$SENSEI_DIR" \
  --product manager-sensei --run-namespace "$RUN_NAMESPACE" \
  --checkpoint story.checkpoint.json --stage-id initiative:story \
  --subject-ref "$EXPECTED_SUBJECT_SHA256" --revision 1
```

Supply the checkpoint basename from the run's `checkpoints/` directory.
Take the stage ID and any expected stage revision, subject digest, and native
store identity digest from the owner's trusted records. To pin the latter,
pass `--native-identity`. The checkpoint stage revision can differ from the
run's admitted revision. Pin the stage revision explicitly when it matters.

Root resolution uses `--sensei-dir`, then `SENSEI_DIR`, then
`workspace.root` from the JSON file specified by `--config`. Relative config
values resolve from the config file's parent. Unconfigured inspection reports
standalone mode. A missing peer is ordinary. Paths selected from exports are
limited to the frozen layout and content-addressed artifact paths. The reader
uses directory descriptors, refuses symlinks and rejects reserved device
stems such as `CON` and `COM1` in selected basenames. The usual Darwin system
directory aliases are accepted as intermediate components. The reader compares
the opened file descriptor with the named entry before and after reading.
These checks detect observable replacement during an individual read. They
provide no atomic snapshot spanning multiple files or changes after inspection.

The selected manifest binds local references to the product, repository and
native run. A foreign reference needs an independently vetted exact
`--trust-producer PRODUCT=RUN_ID` input. Every reference, including a
`derived_view`, must match the checkpoint subject. Immutable evidence bytes
must exist beneath the selected run and match their artifact digests.
`artifacts_verified` counts unique evidence blobs whose bytes passed verification.
Derived views are disposable and excluded from that count, byte verification
and required output evidence. Provenance authentication and trust in the
workspace copy remain with the operator and native product.

## Diagnostics and recovery

| Status | Exit | Operator interpretation |
| --- | ---: | --- |
| `verified` | 0 | The requested export checks passed, or inspection is unconfigured. `native_replay_check` asks the owner to verify the original retained receipt. |
| `stale` | 3 | The export is archived, last-seen, outside the allowed age, superseded, or mismatched to the expected subject or stage revision. Check the current native record. |
| `unsupported` | 4 | The schema, layout, backend, feature, or bounded read profile is unsupported. Use the owning product's compatible inspection command. |
| `incomplete` | 5 | The run is unsettled, the backend is unavailable, the requested evidence changed during a read, or the peer v1 layout is incomplete. Hold and inspect the original. |
| `missing_evidence` | 6 | A required manifest, checkpoint, artifact, or replay binding is missing. Preserve the original native evidence and consult the owner. |
| `unknown_effect` | 7 | Intent or dispatch is unresolved. Reconcile the exact original operation with the native owner. An evidence problem can appear alongside this status. |
| `invalid` | 8 | A safety, integrity, redaction, or source binding check failed. Hold the export for native inspection. |

Reports use fixed messages and product command names. The native inspect
command returned with each selected run is the starting point for finding the
original operation. Use the Manager journal, Code attempt evidence, Review PR
ledger, or QA journal and frozen bundle as appropriate. Reconciliation belongs
to the owner and depends on its exact operation identity and native checks.

The status cache is disposable. A missing or unsafe cache leaves immutable
verification independent. Original receipts, pending or unknown operations,
and allowance records remain subject to the native retention policy. An
`unknown_effect` report includes an independent `evidence_status` for the
reference checks. When those checks fail, `evidence_issue` gives the safe reason
code. Reconcile the original operation even if referenced evidence is missing
or invalid. A checkpoint marked for replay needs a terminal acknowledged state, the original
operation ID and verified non-disposable output. Treat this as a prompt for
native receipt verification.

## Integration and bounds

Import `inspect_workspace`, `verify_checkpoint` or `doctor_workspace` from
`sensei_core.workspace`. The first two return a report dict with `exit_code`.
Call `add_cli(commands)` with the parent argparse subparsers to register
`workspace inspect` and `checkpoint verify`. The host can call
`add_doctor_args(parser)` to accept root settings, then include
`doctor_workspace(args.sensei_dir, config=args.config)` in its doctor result.
Doctor without a root or config reports reader capabilities without probing a
workspace. Each workspace command emits redacted JSON.

The reader has no private runtime dependencies. It uses POSIX secure file
access, accepts up to 1 MiB per JSON document, 128 artifact references,
16 MiB per UTF-8 text artifact and 64 MiB of unique referenced bytes per
checkpoint. JSON artifacts use `application/json` or a `+json` subtype.
Artifacts with `text/*` media must be valid UTF-8 without NUL bytes. Other
referenced media return `unsupported` because the reader cannot verify their
redaction. The reader screens normalized credential keys and recognizable
credential strings. Tokens in arbitrary encodings, split values, novel token
formats and other sensitive content can evade these heuristics. Native
redaction and application-specific payload validation remain the producer's
responsibility.

Freshness requires a timezone-aware observation time and `fresh_readback` in
both selected exports. The default maximum age is 24 hours and is configurable
with `--max-age-seconds`. Observations more than five minutes ahead of the
reader clock are stale. Freshness describes the export observation. The native
CLI can check newer state.

Root inspection checks the known v1 directories without enumerating runs.
Checkpoint verification covers the selected envelope and its references.
Native store locators are opaque. Event timelines and the independent
knowledge snapshot grants in [Knowledge snapshot v1](snapshot.md) have their
own verification boundaries. Removing this Core module requires no workspace
migration or data rollback.
