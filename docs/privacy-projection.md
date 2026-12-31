# Task-local privacy projections

Keep the product's independent checks in the request path. With one session
per product task and worker thread, the P2 API projects decoded JSON values
and free text before they are assembled for external use.

```python
from sensei_core.privacy import PrivacySession, require_clean

with PrivacySession() as task:
    projected = task.sanitize({"contact": "demo@example.org", "retries": 2})
    assert projected["contact"] != "demo@example.org"
    assert projected["retries"] == 2

require_clean({"source": "examples/example.py"})
```

Use the unbound `require_clean` for independent records. It rejects reserved
placeholders. For a product rechecking its own projected request within one
live task, supply `task.require_clean` as the final verifier alongside
`task.sanitize`. The bound method recognizes only exact pseudonyms issued
by that session. It still checks surrounding content, structured categories,
the native action and any supplied policy. A generic mask has no issuing
task identity and is refused by this verifier. Use the sealed final boundary
when the operation needs to transport masked fields. Never disable the
product's native or destination checks to accommodate an unsupported value.

The CLI reads only stdin and emits a JSON value. Use a pipe or stdin
redirection so actual input stays out of command arguments and shell
history. These examples use synthetic data.

```sh
printf '%s\n' '{"contact":"demo@example.org"}' | sensei-core privacy scan --json
printf '%s\n' 'Hello, Mira Kitewell!' | sensei-core privacy sanitize --text
```

The first command emits a P1-format report with action `pseudonymize`.
The second emits a JSON string with a task-local alias in place of the name.
A scan with action `block` emits only the report and exits 1. A projection
refusal exits 1 with a fixed reason and count on stderr. Malformed stdin or
command arguments exit 2. A projection that fails emits an empty stdout.

## Session behavior

- Sensitive text spans and keys are projected. Opaque structured secrets
  and free-text secret assignments are masked as a whole. The report retains
  every detected category, and a stronger block inside such a field refuses
  the entire value. The environment reference exception applies to a single
  whole assignment in a string under the exact `code` key. Other fields and
  nested values receive the ordinary scan.
- Aliases preserve equality for recognized values within the session.
  Names and emails use NFC normalization and case folding. Phone aliases
  use the recognized digits. Recognized split email fields share the
  ordinary email alias on the local field and mask the domain. Consumers
  must treat projected fields as display values and never use them as
  endpoints, paths, credentials or lookup keys.
- Sessions keep at most 4,096 aliases and 65,536 canonical characters in
  process memory. Recheck issued aliases before leaving that session.
  Exit clears the mapping and permanently closes the session. A different
  session treats the previous task's aliases as reserved input. Sessions
  are bound to their entering process and thread. Core exposes no mapping export or restoration API. A product
  that restores its own local values must validate the target and apply its
  native policy before any independent release.
- Input resembling a generated label is masked. A key collision refuses
  the value. Previously projected content supplied as raw input is screened
  again. It cannot establish the provenance of a generated label.
- Plain JSON-native values use limits of 4,096 nodes, 32 nesting levels and
  65,536 characters across keys and values. The CLI additionally bounds
  stdin at 393,216 bytes, requires UTF-8, and rejects duplicate JSON keys.
  Untyped binary data and malformed split email fields are refused.
- `require_clean` refuses any value that would need a projection or includes
  a reserved label. Use it for fields whose exact value must survive.
  Unresolved native treatments and product denials are always preserved.
  Callers must finish any mandatory native transformation before requesting
  a continuation.

## Recognizers and limitations

`PrivacySession(recognizer=classifier, require_recognizer=True)` requires a
caller-supplied local classifier. The classifier receives one string at a
time, including keys, and returns a list or tuple of
`Finding(category, start, end)` records using Python string offsets.
A missing backend, failed classifier, invalid finding or exceeded limit
withholds the entire projection. Callers should emit only the fixed
`PrivacyError` reason and avoid logging tracebacks or input. Core does not
discover, install, or contact external classifiers.

All sensitive examples in the P1 baseline and separate challenge set are
withheld or projected. P2 recognizes common attribution phrases such as
"arrived from", including the documented unlabeled synthetic example.
P2 preserves a line-opening salutation such as "Dear Build Team," when a
recognized organizational unit is followed by `Team` and a comma or
exclamation point. The exception applies only to the greeting heuristic.
Explicit name fields, sender attributions, other findings in the message,
and caller-required classifiers still receive their usual treatment.
Rules cover these signals and the declared policy categories. Arbitrary
unlabeled identities, identifiers spread across unrelated fields and novel
encoding formats need native controls or an explicitly required local
recognizer. Check the complete assembled request at the final boundary.

To roll back this optional path, disable its caller integration and keep
the product's existing filters and independent checks.

Use the [final boundary](privacy-boundary.md) for actual transport or
shared persistence.
