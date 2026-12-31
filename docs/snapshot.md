# Knowledge snapshot v1

This is an offline public wire contract for independently implemented readers.
The producer exports one minimized projection. A recipient checks its own
authorization and pinned source on every read. A snapshot cannot authorize a
read, edit, approval, retry or any kind of dispatch.

## Standalone interchange

The artifact is one closed JSON object, at most 1,048,576 UTF-8 bytes.
Reject duplicate or unknown members at every level, BOMs, floats and nonfinite
numbers. Canonical encoding is Python `json.dumps(obj, sort_keys=True,
ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")`.
Digests are lowercase 64-character SHA-256 hex. Compute `digest` over the
canonical object without that member. Require an independently supplied expected
digest. For each fact compute `id` the same way, omitting only `id`.

All fields in this illustrative shape are required. Replace bracketed values
with valid pins and digests before use.

```json
{
  "schema": "sensei.knowledge/1",
  "producer": "sensei-core",
  "extractor": "python-ast.v1",
  "scope_digest": "<digest>",
  "policy_digest": "<digest>",
  "repositories": [{"id": "app", "commit": "<oid>", "tree": "<oid>"}],
  "coverage": "complete",
  "redaction": "passed",
  "omissions": 0,
  "facts": [{
    "id": "<digest>", "repo": "app", "path": "service.py", "blob": "<oid>",
    "start": 1, "end": 2, "kind": "symbol", "subject": "fetch",
    "target": "", "origin": "observed", "confidence": "exact",
    "evidence_digest": "<sha256 of the complete pinned regular blob bytes>"
  }],
  "digest": "<digest>"
}
```

- Producer, extractor and repo IDs match `[a-z0-9][a-z0-9._-]{0,63}`.
  Pin 1–16 repositories sorted by distinct ID. Each Git OID is 40 or 64
  lowercase hex characters of the same length within a repository.
- Use 0–2,048 facts sorted by distinct ID. Paths are slash-separated UTF-8
  relative paths of at most 512 bytes. For this profile use only components
  matching `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`. No symlinks or submodules.
  Spans are inclusive, positive, one-based line numbers up to 10,000,000.
  A fact must name a pinned repository. Its path, blob, bytes and span must
  be checked against the consumer's own permitted inventory.
- Kinds are `symbol`, `call`, `import`, `test`, `rule` and `hint`.
  Subject and nonempty target are bounded symbolic names matching
  `[A-Za-z_][A-Za-z0-9_.]{0,127}`. Target may also be the empty string.
  Origin is `observed`, `declared` or `generated`. Confidence is `exact`
  or `advisory`. Only `hint` uses generated/advisory. Only `rule` uses
  declared/exact. Other facts use observed/exact. A declaration still needs
  independent approval and a hint is never evidence of coverage.
- `redaction` must equal `passed`. `coverage` is `complete` (nonempty facts,
  zero omissions) or `incomplete` (positive omissions). Omissions is an integer
  from 0 through 1,000,000. Boolean values cannot stand in for integers.
  Incomplete evidence cannot satisfy a mandatory request.

## Independent reader

The caller provides a trusted local grant separate from artifact data. For the
portable preview use exactly `producer`, `extractor`, `scope_digest`,
`policy_digest`, `repositories`, `paths` (object mapping every repo ID to
its own list of allowed relative paths) and `snapshot_digest`. The first
five must match the projection exactly. Repository roots are a separate
mapping of repo IDs to trusted local Git checkout paths, never taken from the
projection. Never fetch missing data. Validate the grant and compare every
path before any source access. A changed scope requires a fresh projection.

For private cross-product checks each product exposes its own local module
`core_snapshot.py` with `verify_snapshot(raw: bytes, *, grant: dict, roots:
dict) -> dict`. Use a redacted `status` of `verified`, `incomplete`, `stale`,
`incompatible`, `denied` or `invalid`. No paths or content in diagnostics.
Products choose their own native preview command and stricter behavior. Execute
no imported source. Verification is independent of an optional envelope and
requires no service, peer installation or writable shared store.

## Producer and operator example

Use a host-authorized checkout and a private, empty, physical export directory
outside source trees, run evidence and derived caches. Supply two JSON objects
from the host. The producer grant has the reader fields above except
`snapshot_digest`. Set `producer` to `sensei-core`, `extractor` to
`python-ast.v1` and supply the host's current policy and scope digests.
For example, the paths mapping can be `{"app":["service.py"]}`. The roots
object maps the same IDs to absolute physical paths. Pin immutable commits and
their exact trees, with at most 2,048 paths per repository in the wire grant.
Default extraction limits are lower and apply independently.

```sh
sensei-core knowledge export --json --grant producer.json --roots roots.json \
    --directory "$out"
sensei-core knowledge verify --json --grant consumer.json --roots roots.json \
    --snapshot "$out/$digest" --envelope "$out/$envelope"
```

The first command builds in memory. To reuse a private index explicitly, add
both `--cache-parent "$cache"` and `--trust-domain "$principal"`. See the
[index guide](index.md). The index and the witnesses in the export directory
have independent lifetimes. Use the returned `digest` and `envelope` as the
two filenames. The receiver must obtain the approved digest and its current
read grant independently. Never derive trust from the incoming files. A
consumer with fewer permissions requests a new, smaller projection.

The snapshot identity excludes its own digest. The v1 envelope uses the
`knowledge.v1` feature and a single item whose digest covers all canonical
snapshot bytes, including the identity. No closed v1 schema fields change.
The envelope is optional for direct file exchange. If supplied, it must agree
with this producer version and the snapshot. Each publication is immutable
and atomic. If interrupted between publications, retry the same inputs.
Use the pair only after successful verification of both files. A partial
graph reports `incomplete` and a nonzero exit even when an artifact was
produced. Never dispatch on a partial preview.

## Reproduce the reader comparison

With an explicit environment containing the five local builds, run
`python -I -B evaluation/snapshots/compare.py`. The script imports the
already installed readers, creates two temporary original Git histories and
checks current access and source evidence. It never installs or clones peers.
Select one or more readers with repeated `--reader` flags for development.
A missing reader fails its row. Source and installed evidence are distinguished.
Reader compatibility alone does not qualify planning, execution, usage,
privacy or recovery. To roll back, disable new exchanges and retain evidence
for native runs. Removing the disposable index alone cannot revoke access.
