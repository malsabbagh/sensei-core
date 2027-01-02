# Settings for a new plan

Start offline with no selected provider, endpoint, credential reference or
state path, no read roots, zero budget, network disabled and standard privacy.
No files are discovered automatically. The CLI only reads the named files
and the single environment variable below.

```sh
sensei-core config explain --json
SENSEI_CORE_SETTINGS='{"budget_units":8}' sensei-core config explain --json \
  --profile src/sensei_core/config/fixtures/profile.json \
  --settings '{"budget_units":3,"read_roots":[]}'
```

The second example uses the synthetic profile from the repository root.
The budget becomes 3, access is empty and the provider is shown as configured.
Try `--project src/sensei_core/config/fixtures/denied-project.json` for a
`project_authority` refusal. Invalid input returns a fixed error on stderr.
No paths, aliases, JSON fragments or variable values appear in diagnostics.

## Composition

Each document must be a JSON object limited to 65,536 UTF-8 bytes. Explicit
`null`, unknown keys and duplicate keys are errors. Pass each of `--profile`,
`--project` and `--settings` at most once to avoid replacing an earlier
restriction. In increasing precedence, the layers are defaults,
operator profile, project suggestions, `SENSEI_CORE_SETTINGS` JSON and explicit
`--settings` JSON. File paths in settings resolve against the physical file's
directory. Other paths resolve from the invocation directory or library `base`.
No shell expansion occurs. A repository can only restrict settings. Explicit
`--trust-project` additionally accepts its suggested `state_root`. Only trust a
reviewed file and location, and recheck both before using any resolved path.

| Setting | Rule |
| --- | --- |
| `provider` | Last operator selection wins. A different provider after binding an endpoint or credential is a conflict. Start a new plan with a consistent profile. |
| `endpoint_ref`, `credential_ref` | Opaque product aliases. Select a provider in the same or an earlier layer. Projects cannot supply routing keys, even when trusted. |
| `state_root` | Nonempty path. Last permitted source wins. Resolution creates nothing. |
| `read_roots` | List of up to 64 directories. Intersect all supplied scopes by path components, keep narrower descendants and collapse redundant roots. Empty denies all. |
| `budget_units` | Integer from 0 to 2^53−1. Minimum of supplied caps in the same product-defined unit. Zero forbids spending. |
| `allow_network` | Boolean conjunction. Any false wins. |
| `privacy` | Strict wins over standard. No opt-out. |

Project suggestions and native ceilings cannot grant scope, network access or
budget without an explicit operator setting.
The library also accepts the product's native restrictions as a final layer.
A plan describes limits only. The product must independently enforce its
permissions, revalidate paths at use, authorize a route and check budgets.
Provider, endpoint and credential aliases permit an ASCII letter followed
by up to 95 ASCII letters, digits, underscores, dots or hyphens. Supply only
names from the product's registry. Never pass secret values or raw URLs.
Only the product can look up a reference. Core reads no credential variables.

A credential reference stays bound to the chosen destination, including the
provider's default endpoint. Changing that destination while inheriting the
old reference fails with `endpoint_conflict`. To switch destinations under
the same provider, explicitly select both aliases together in the new layer.
For example, the following invocation selects a synthetic endpoint and
credential reference together. The product must still verify the pairing.

```sh
sensei-core config explain --json \
  --profile src/sensei_core/config/fixtures/profile.json \
  --settings '{"endpoint_ref":"second","credential_ref":"second_demo"}'
```

```python
from sensei_core.config import resolve

admitted = resolve(
    invocation={"read_roots": ["lib"], "budget_units": 8},
    native={"budget_units": 2, "allow_network": False},
)
assert admitted.budget_units == 2
public_record = admitted.explain()
```

Library callers explicitly supply `environment=os.environ` to use the CLI's
environment layer. `Plan` is immutable. Resolve again for new work. Retain the
old plan for admitted work and make a fresh product decision before changing it.
Only persist `explain()`. It reports version 1, source categories, effective
limits, root count and presence of private fields. Its digest covers the
version and effective settings including normalized paths and reference IDs,
using SHA-256 over sorted, compact, ASCII-escaped JSON. It excludes unrelated
environment values, source filenames, secret values and arbitrary input bytes.
Digest equality reveals repeated settings and can permit guessing low-entropy
inputs. Keep fingerprints local. Credential rotation behind an unchanged
reference is invisible to Core. A digest never authorizes use.

## Opt-in migration

| Existing owner | Explicit mapping for an adapter | Retained by product |
| --- | --- | --- |
| Manager | Approved scope and spending ceiling to native restrictions | Approval, planning and admission |
| Code | Selected run provider to provider alias, registered endpoint to endpoint reference | Provider profile, execution and edits |
| Review | Resolved provider flag or REVIEWSENSEI_PROVIDER to provider alias | Model, review policy, credential lookup and findings |
| QA | Resolved stage provider to provider alias, comparable caps to native limits | Stage selection, planner configuration, check verdicts and distinct byte or token caps |

No adapter or automatic conversion is enabled. Do not mix units. For rollback,
stop passing Core settings and use the product's existing standalone resolver
on new plans. Preserve product restrictions and previously admitted settings.
No workspace or settings file migration is required.

For cross-product operator activation profiles (`sensei.activation/1`), mode
selection (`standalone`, `preview`, `enabled`), and readiness diagnostics, see
[docs/activation.md](activation.md). `SENSEI_CORE_SETTINGS` remains strictly
separate from `sensei.activation/1`.
