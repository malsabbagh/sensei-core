# Model route profiles

Register only routes that the product has already configured. Core describes
and freezes a choice before the product looks up credentials or launches
anything. API origins and CLI executables require separate, explicit trust.
Product authorization, exact destination and executable identity checks,
redirect policy and credential binding still apply at dispatch. Resolution
uses the previously admitted F3 settings including the network restriction.

Save this synthetic registry as `models.json` to try the CLI.

```json
{
  "version": 1,
  "profiles": [{
    "provider": "fixture",
    "model": "example",
    "mode": "api",
    "endpoint": {"ref": "demo", "url": "https://fixture.invalid/v1"},
    "requires_network": true,
    "reasoning": ["off", "low"],
    "schemas": true,
    "tools": false,
    "limits": {"timeout_seconds": 20, "max_output_tokens": 128}
  }]
}
```

```sh
sensei-core models list --registry models.json --json
sensei-core models explain --registry models.json --model example --mode api \
  --settings '{"provider":"fixture","endpoint_ref":"demo","allow_network":true}' \
  --trust-origin https://fixture.invalid --reasoning low --schemas --json
```

Each row is keyed by provider, model, invocation mode and endpoint alias.
Provider and model are public catalog aliases. An optional `model_id` holds the
private provider-specific identifier. Endpoint URLs, endpoint aliases, CLI
executable paths and account or credential identifiers belong in private
operator configuration. Core outputs public aliases, capability declarations,
the requested options and the category of each setting's source. A host
should declare CLI executables as absolute paths and set `requires_network`
according to its own configured invocation. API endpoints use HTTPS or a
literal loopback HTTP address. Each API profile requires an exact approved
origin. Policy origins contain only the scheme, host and optional port.
Core normalizes case and default ports, and verifies the declared endpoint
origin against its URL. Executable allowlists use normalized absolute paths.
Core performs syntactic checks and leaves connection-level enforcement to
the product.

Select a declared reasoning option, or omit it for the product to apply its
own configured behavior. `--schemas` and `--tools` require those capabilities.
`--limits` takes a JSON object, for example `'{"timeout_seconds":10}'`. Each
requested limit must be declared and at or below the profile's ceiling.
The registry and selections reject unknown fields. Change `--reasoning low`
to `--reasoning high` to see the fixed `incompatible_capability` refusal.
The resolver returns a refusal for an exact profile that is absent.

## Saving a selection

Use `models edit` with the same flags as `models explain` plus `--target` set to
a new absolute file path in an existing private directory. The POSIX directory
must have mode 0700, be owned by the caller and have a physical path outside
source repositories. The default action previews the resolved selection.
Repeat the same command with `--apply PREVIEW_ID` to create the selection with
mode 0600. Keep the preview ID local. It binds the resolved route options,
exact selection bytes and target directory identity and metadata. Preview
again if the directory changes. The operation publishes a complete new file and refuses to replace an existing file, including a symlink. Use
`--selection` in a subsequent `models explain`, along with the same explicit
operator policy and registry, to read the selection. The file holds public
model and invocation options. Registry trust, credentials, operator settings
and product files stay with their existing owners. Roll back by ceasing to
pass the saved selection and returning to the previous invocation.

## Product input mapping

| Product | Native configuration to map after selection |
| --- | --- |
| Code | `src/code_sensei/llm_routing.py` route and tuple-bound reasoning, with operation limits and staged adapter capabilities |
| Manager | `manager_sensei/llm_routing.py` resolved route fields, model-scoped reasoning and native limits |
| QA | `qasensei_v2/planner/routing.py` stage route, endpoint restrictions, CLI mode and validated reasoning capability |
| Review | `src/review_sensei/llm_routing.py` explicit inference route, provider options and resolved byte and token limits |

Products choose the mapping and preserve their own precedence and approval
rules. The synthetic equivalence tests begin with already selected routes.
Native runtime integration requires product qualification.
