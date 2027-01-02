# Operator activation contract (`sensei.activation/1`)

Sensei Core provides a shared, product-independent activation contract for
`manager-sensei`, `code-sensei`, `review-sensei`, and `qa-sensei`. Installing
`sensei-core` alone changes nothing: unchanged product invocations remain
`standalone` with zero Core imports.

## Modes and shared CLI flags

Every participating product launcher exposes the same three modes and shared
options alongside its native workflow arguments:

| Flag | Rule |
| --- | --- |
| `--core-profile PATH` | Explicit local `sensei.activation/1` JSON file (at most once). Never auto-discovered. |
| `--core-mode standalone\|preview\|enabled` | Per-invocation mode selector (at most once). |
| `--core-explain --json` | Read-only redacted diagnostic (`sensei.activation-explain/1`) with `authorization_granted: false` and `effects_occurred: false`. Omit `--json` for matching human output. |

| Mode | Semantics |
| --- | --- |
| `standalone` | Default for unchanged invocations. No Core import, no global discovery, no new network/budget/index effects. |
| `preview` | Checks build compatibility, capabilities, inputs, limits, and holds with zero persistent effects (no dispatch, reservation, write, journal mutation, cache publication, or approval). |
| `enabled` | Activates supported capabilities within resolved ceilings. Missing capabilities, incompatible builds, stale/revoked grants, or unverified destinations hold before any effect. |

## Build compatibility and capabilities

`sensei_core.activation.describe_core_build()` verifies every declared hook in
`CAPABILITY_HOOKS` and computes a canonical `capability_digest`. Consumers check
compatibility with `check_compatibility(...)`:

- Missing Core reports `core_absent`.
- An offline artifact reader without an in-process adapter reports `adapter_missing`.
- A same-version wheel with missing hooks or a mismatched `capability_digest`
  reports `incompatible_build`.
- Unknown or unsupported required capabilities report `unsupported_capability`.

## Profile precedence and stricter limits

Profiles use schema `sensei.activation/1` and are strictly separate from
`SENSEI_CORE_SETTINGS` (F3 closed v1 settings) and `SENSEI_DIR` (workspace v1).

Precedence increases in this order:
`default` → `profile.defaults` → `profile.product` → `profile.workflow` → `invocation` → `project` → `native`.

- Defaults start offline (`allow_network: false`), zero budget (`budget_units: 0`),
  `privacy: "standard"`, `read_roots: []`, `allowed_routes: ["offline"]`, and
  `cache_enabled: false`.
- Only choices listed in `defaults.overridable` (default `["mode"]`) may be
  replaced by lower layers.
- Ceilings (`budget_units`, `allow_network`, `privacy`, `read_roots`,
  `allowed_routes`, `cache_enabled`, `max_cache_bytes`, `max_cache_age_seconds`)
  only narrow; any attempted widening or privacy downgrade is refused.
- `required_protections` accumulate by union across all layers.
- Untrusted `project` restrictions can only narrow access and can never widen
  mode or supply routes or credentials.
- Duplicate JSON keys, unknown fields, unsupported schema versions, invalid modes,
  credential/secret keys, ambiguous aliases, and escaping or symlinked relative
  references are refused before any side effect.
- Downgrading an already-admitted protected job (`admitted_mode="enabled"`) to
  `standalone` or `preview` is refused (`admitted_downgrade_forbidden`).

## CLI inspection and vectors

```sh
sensei-core activation capabilities --json
sensei-core activation vectors --json
sensei-core activation resolve --product code-sensei --workflow staged \
  --core-profile src/sensei_core/activation/profiles/mixed.json --json
sensei-core activation explain --product code-sensei --workflow staged \
  --core-mode preview --core-explain --json
```

## Diagnostics and reason codes

`explain_activation(request)` returns a redacted `sensei.activation-explain/1`
document; `format_explanation_human(doc)` renders matching human output. Both
never open credentials, never echo raw paths or secret canaries, and always
report `authorization_granted: false` and `effects_occurred: false`. A ready
explanation never authorizes a later send; hosts must re-verify grants, privacy,
and destination immediately before dispatch.

| Reason code | Status | Exit | Remediation |
| --- | --- | ---: | --- |
| `standalone_default` | `ready` | 0 | Running standalone without importing Core; opt in with `--core-mode` or `--core-profile`. |
| `preview_ready` | `ready` | 0 | Preview passed with zero persistent effects; switch to `enabled` with verified grants to execute. |
| `enabled_ready` | `ready` | 0 | Activation checks passed; host must still verify grants, privacy boundary, and destination at dispatch. |
| `core_absent` | `hold` | 1 | Install the pinned compatible `sensei-core` wheel or run in `standalone` mode. |
| `adapter_missing` | `hold` | 1 | Install the matching in-process adapter instead of an artifact-reader-only package. |
| `incompatible_build` | `hold` | 1 | Replace the same-version wrong build with the pinned wheel matching `capability_digest`. |
| `unsupported_capability` | `hold` | 1 | Upgrade `sensei-core` or remove unsupported capability requirements. |
| `unsupported_route` | `hold` | 1 | Select an allowed and qualified route class (such as `offline`). |
| `unverified_destination` | `hold` | 1 | Approve the target origin or executable in host route policy. |
| `revoked_grant` | `hold` | 1 | Obtain a freshly authorized grant from the native product authority. |
| `stale_grant` | `hold` | 1 | Refresh the grant against current pins and policy digest. |
| `narrowed_grant` | `hold` | 1 | Re-plan or rebuild under the narrowed grant scope. |
| `stale_source` | `hold` | 1 | Re-pin commit and tree or authorize an explicit refresh. |
| `incomplete_coverage` | `hold` | 1 | Provide complete authorized evidence and required peer pins. |
| `insufficient_budget` | `hold` | 1 | Approve a sufficient operator budget ceiling or run in `preview`/`standalone`. |
| `admitted_downgrade_forbidden` | `refused` | 1 | Resume under original admission or start a new standalone job. |
| `non_overridable_choice` | `refused` | 1 | Remove the conflicting override or allow it in operator defaults. |
| `budget_widening_refused` | `refused` | 1 | Lower `budget_units` within the operator ceiling. |
| `path_widening_refused` | `refused` | 1 | Restrict `read_roots` inside the operator ceiling. |
| `route_widening_refused` | `refused` | 1 | Restrict `allowed_routes` to a subset of higher-precedence routes. |
| `network_widening_refused` | `refused` | 1 | Keep `allow_network: false` or enable it in the operator ceiling. |
| `privacy_downgrade_refused` | `refused` | 1 | Keep `privacy: "strict"`. |
| `cache_widening_refused` | `refused` | 1 | Keep cache settings and retention within the operator ceiling. |
| `project_authority` | `refused` | 1 | Remove privileged fields or mode widening from untrusted project input. |
| `duplicate_key`, `unknown_field`, `unsupported_schema`, `invalid_mode`, `invalid_profile`, `invalid_reference`, `ambiguous_alias`, `credential_field_forbidden` | `refused` | 2 | Fix the malformed or disallowed activation profile / CLI input before retrying. |
| `unreadable_profile` | `refused` | 1 | Point `--core-profile` to an existing readable regular UTF-8 JSON file. |

## Migration from previous settings

- `SENSEI_CORE_SETTINGS` remains unchanged as a closed F3 v1 settings channel.
- `SENSEI_DIR` remains workspace v1 selection only.
- Existing `sensei.knowledge/1`, `sensei.workspace/1`, and `sensei.integration-*/1`
  artifacts round-trip unchanged with no new keys added.
- Roll back by omitting `--core-profile` and `--core-mode` (or setting
  `--core-mode standalone`) for new work while preserving existing admitted jobs.
