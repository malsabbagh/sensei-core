# Private knowledge index

Core builds derived Python and architecture facts from exact, host-authorized
paths at a pinned Git commit and tree. The host supplies the current
`Grant(trust_domain, repository_id, policy_digest, paths)` on every call.
A grant is an input from the native authority. Use a distinct trust domain for
each principal or isolation boundary and change the policy digest when the
host's policy changes. Supply the full commit and tree IDs.

```sh
sensei-core knowledge index \
  --repo "$repo" --commit "$commit" --tree "$tree" \
  --trust-domain local-user --repository-id example \
  --policy-digest "$policy_digest" --allow src/example.py
```

Use the same arguments with `knowledge inspect` to view aggregate status
without creating cache paths or reading source bodies. Add `--rebuild` to
`index` to replace the snapshot with a cold build. Add `--no-cache` to build
in memory without resolving or accessing the cache. The Python API
`sensei_core.knowledge.index.index` returns an `IndexResult` with the pinned
`graph` and aggregate `report`. An unavailable cache falls back to an in-memory
graph. Check graph coverage independently before using any facts.

## Location and retention

Standalone calls use a dedicated `sensei-core-index-v1` directory under the
absolute, physical `XDG_CACHE_HOME`, or under `~/.cache` by default. Set
`--cache-parent` to choose a different physical parent. Workspace calls pass
`--workspace-root` and explicitly opt in with a separate `--cache-parent`.
The index refuses symlink components, Git worktree ancestors, workspace
v1 roots and overlap with the supplied workspace root. Give it a parent outside native state and
immutable exports.

Core binds each partition to the local Git common directory identity, trust
domain, repository ID, exact authorized paths, policy, extraction and resolver
versions, interpreter grammar, layout and limits. It checks the live Git pins
and authorized inventory before lookup. A partition retains up to four tree
snapshots and their normalized, versioned blob syntax. Commit provenance is
recorded separately from each tree graph. Entries are owner-only and
checksummed. An exclusive partition lock protects staged publication and
atomic replacement. The persistence sink checks the normalized records with
Core privacy screening before staging. Refused or oversized records remain
in memory for the authorized caller.

Run `sensei-core knowledge prune` for a preview and add `--apply` to remove
expired partitions and interrupted staging files. `--all` includes fresh
partitions in the preview or cleanup. Use the same location flags as the
writer. A busy index returns a safe status and retains live data. The index
allows up to 32 partitions, 8 MiB of published data per partition and 30 days
since publication. Reads are inspection only and do not extend retention.
A writer may transiently stage one additional bounded entry in its partition.
A corrupted entry is a miss and a subsequent build can replace it.

To roll back, use `--no-cache` and preview or prune the derived cache.
The cache contains no native checkpoint, receipt or exported run artifact.
Consumers retain and independently verify the artifacts required by active
runs. Keep any required receipt failure in the native hold path.

## Incremental refresh and impact

Use `knowledge refresh` with the same target arguments as `index` plus
`--base-commit` and `--base-tree`. Authorize the exact paths the caller may
read at both revisions, including known additions or deletions when the
native grant permits them. Core never expands the supplied grant to discover
other paths.

```sh
sensei-core knowledge refresh \
  --repo "$repo" --commit "$commit" --tree "$tree" \
  --base-commit "$base_commit" --base-tree "$base_tree" \
  --trust-domain local-user --repository-id example \
  --policy-digest "$policy_digest" --allow src/example.py
```

The CLI reports counts. The Python `refresh` API returns a pinned `graph`,
the aggregate `report` and a scoped `impact` with changed paths and fact IDs,
transitive dependents, callers, tests, policy fact IDs and unresolved evidence.
Run the same query with each consumer's current grant. A narrower grant
builds its own graph and can have a different impact result. If the base pin
is unavailable locally, refresh builds the target and reports unavailable
impact.

Refresh reuses path-independent Python syntax and recomputes relationships
for the full bounded authorized target on a tree miss. This also accounts
for newly resolvable references and changed package layouts. The reverse walk
visits each affected path once, including in cycles. Identical trees can
reuse the verified graph and bind it to a different verified commit. Hit,
miss, recomputation and invalidation counts are diagnostics outside graph
identity. An affected test is an advisory lead for native selection.
