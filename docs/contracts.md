# Core v1 interchange

Core v1 exchanges a manifest of content references. It leaves workspace-v1 and
each product's standalone behavior unchanged. The wheel includes
[the closed JSON Schema](../src/sensei_core/contracts/envelope-v1.schema.json)
and redistributable synthetic [success](../src/sensei_core/contracts/vectors/success.json)
and [refusal](../src/sensei_core/contracts/vectors/refusal.json) vectors. Public
consumer tests can copy those JSON files and implement the checks below
independently, with no private repository access or Core installation.

## Try it offline

With Core installed, validate a packaged example from any working directory.

```sh
python -c 'from importlib.resources import files; print(files("sensei_core.contracts").joinpath("vectors/success.json").read_text(encoding="utf-8"))' |
  sensei-core validate - --json --require envelope.v1
```

Use `sensei-core validate FILE --json` for a local file. Supply a regular file
or pipe a finite stream through stdin with `-`. Named pipes as file arguments are refused. Omit `--json` for the status alone. Exit 0 means the
envelope passed, 1 means refusal and 2 means invalid CLI arguments.

```python
from importlib.resources import files
from sensei_core.contracts import negotiate, validate

agreement = negotiate(1, required=["envelope.v1"], optional=["preview.v2"])
assert agreement == {"status": "ok", "enabled": ["envelope.v1"], "unavailable_optional": 1}
raw = files("sensei_core.contracts").joinpath("vectors/refusal.json").read_bytes()
assert validate(raw, require=["envelope.v1"])["status"] == "unsupported"
```

The library accepts bytes or text for one record. Pass the original bytes so
duplicate keys remain detectable. Both interfaces return only fixed diagnostic
codes, locally known feature IDs, counts and a verified identity on success.

| Status | Meaning and consumer action |
| --- | --- |
| `ok` | Structure, negotiation, hashes and declared evidence pass. Apply native checks before use. |
| `invalid` | Unreadable, oversized, malformed, duplicate, unordered or inconsistent input. Reject the record. |
| `unsupported` | Incompatible major or missing mandatory capability. Stop the requested operation. |
| `missing_evidence` | Incomplete coverage, no items or unchecked redaction. Obtain complete evidence. |
| `policy_denied` | Reported policy denial or blocked redaction. Keep the block. |

A producer can recompute a digest or falsely report a pass. The consumer must
verify producer trust, repository and actual trees, permissions and scope,
policy, redaction, provenance, supported payload kind and referenced bytes
against its own evidence. Core does no repository lookup, fetch, authorization
or approval. Use opaque synthetic or locally assigned IDs, never personal data,
paths or credentials. Validation cannot determine whether an ID contains a secret.

## Wire rules

* Use one UTF-8 JSON object without a BOM, at most 65,536 bytes including
  whitespace. Reject duplicate decoded keys at every depth, unknown members,
  floats, non-finite numbers and booleans in integer fields. Every property in
  each schema object is required. The schema checks structure. Wire limits,
  ordering, negotiation, integrity and policy checks apply separately.
* IDs are lowercase ASCII tokens matching `[a-z0-9][a-z0-9._-]{0,63}`.
  Feature arrays have at most 32 IDs each and are disjoint. Require
  `envelope.v1` in `features.required`. Pin 1–16 distinct tree roles to full
  lowercase 40- or 64-hex Git object IDs. Reference at most 256 items by ID
  and digest. Sort features by ID, trees by role and items by ID in strictly
  increasing ASCII order. Reject repeats instead of silently dropping them.
* All digests use SHA-256 in lowercase hex. `scope_digest` binds the producer's
  authorization scope, `policy.digest` the identified policy,
  `provenance.evidence_digest` the extractor evidence and each item digest
  its referenced bytes. Products agree on those external bytes independently.
  A passing record declares `allow`, `complete`, `passed` and at least one item.
* Hash JSON with object keys sorted recursively by ASCII value, no whitespace,
  unescaped ASCII strings and shortest decimal integers. Array order is fixed
  as above. Hash the payload object for `content_digest`. Then hash the entire
  object including that digest and omitting only `identity` for `identity`.
  A change to scope alone changes the identity even when the payload is identical.

## Reproduce the vectors

The [standalone generator](../evaluation/contracts/vectors.py) uses only
Python's standard library. It emits one file on stdout. A consumer can run it
without importing Core or reading the packaged vectors.

```sh
python -I evaluation/contracts/vectors.py success | sensei-core validate - --json
```

| Argument | Expected status | Change from success |
| --- | --- | --- |
| `success` | `ok` | Complete envelope with one unavailable optional feature |
| `refusal` | `unsupported` | Unknown mandatory feature |
| `incomplete` | `missing_evidence` | Declared partial coverage |
| `denied` | `policy_denied` | Explicit denial with valid integrity digests |
| `tampered` | `invalid` | Item changed after computing both digests |

Each file ships in `sensei_core.contracts/vectors` under the matching name with
a `.json` extension. To implement the same examples in another language,
use the success vector's literal IDs, roles and statuses. The synthetic tree
pins are 40 copies of `1` and `2`, respectively. Starting with that object as
`record`, regenerate every digest using only the standard library.

```python
import hashlib
import json


def digest(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


record.pop("identity", None)
record["scope_digest"] = digest("synthetic-scope")
record["policy"]["digest"] = digest("synthetic-policy")
record["provenance"]["evidence_digest"] = digest("synthetic-evidence")
record["payload"]["items"][0]["digest"] = digest("synthetic-item")
record["content_digest"] = digest(canonical(record["payload"]))
record["identity"] = digest(canonical(record))
```

Success has identity
`3147fe9963a8bf4991f8b219b6523c2067cd4cc5f6865d2add417a12e0d65f1f`.
Append `unknown.v2` to the required array and rerun the snippet to generate
the refusal. Its identity is
`57547b6221d0ff19c7c9361e4d1dbaf7b8cef186a7e383046d91da32a5ff612d`.
The latter is internally consistent but requires an unsupported capability.

## Compatibility and rollback

Require an explicit major, currently 1. Minor versions 0–65535 are accepted
only within the same closed shape and understood mandatory semantics.
Negotiation accepts explicit lists or tuples. It enables the intersection with
local capabilities, currently `envelope.v1` and `knowledge.v1`. For the latter,
verify the [separate projection](snapshot.md) against an independent grant
and the actual source pins. Unavailable optional features
can be skipped without touching existing standalone flows. Repeated
`--require` flags or the library's `require` list add reader requirements.
A producer's optional feature satisfies a reader requirement only if both
parties enable it. A missing or locally unsupported feature cannot satisfy it.
The reader rejects invalid major numbers and reports an unknown major as
unsupported before applying any v1 rules. For v1, it checks shape, ordering,
producer features and integrity before applying reader requirements, then
evaluates policy and evidence.
Never drop a mandatory capability to retry. Never use a fallback to evade a
policy block.

Announce deprecations in release notes and retain v1 examples and semantics
throughout the major. Introduce changed shapes or breaking semantics under a
new major with new vectors. To roll back, disable the optional adapter, restore
the last compatible wheel and continue independent operations under product
policy. Reject incompatible records and regenerate from trusted inputs when
needed. No workspace migration is involved.
