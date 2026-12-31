# Pinned Python evidence

Call `build_graph` with a repository already approved by the host, the full object IDs of its commit and tree, and the exact Git paths the host authorizes for this task. An empty grant returns a generic gap. Directory names do not authorize descendants. Files are read from pinned Git blobs, so working-tree edits do not affect the result. Core uses local Git with lazy fetch, replace objects and inherited Git settings disabled.

```python
from sensei_core.knowledge import DocumentLink, build_graph

# The host issues the repository and path grant. Resolve both pins before issuing it.
graph = build_graph(
    approved_repository,
    commit=approved_commit,
    tree=approved_tree,
    paths=("gateway.py", "service.py", "client.py", "tests/test_fetch.py", "policy.txt"),
    documents=(DocumentLink("policy.txt", ("service.py", "client.py"), "policy", trusted=True),),
)
for edge in graph.edges:
    print(edge.source, edge.kind, edge.target)
for gap in graph.gaps:
    print(gap.code)
```

Graph records include Git blob IDs, complete-file SHA-256 evidence digests, relative paths, module names, per-blob fact IDs, and versioned extraction and resolution metadata. Spans use one-based lines and zero-based UTF-8 byte columns, with exclusive end columns. Edges always point from the observed source to its target. `reverse_edges` provides the same edge records ordered by target for reverse lookup. `Graph.to_dict()` produces canonical local JSON data without source bodies or literal values. Apply the host's privacy policy before persisting or exporting this record.

Python definitions, imports, named methods and direct calls resolve using the longest selected module root, with `src` and the repository root as defaults. Duplicate module bindings, unavailable peers, wildcard imports and dynamic references emit gaps. Static edges describe syntactic relationships and cannot establish call frequency, runtime dispatch or feasibility. A covered file has parsed syntax or structural document facts. Check collection gaps before using it for an obligation. `Limits` bounds the requested paths, blob size, total bytes, parser depth and work, and graph output. Unsupported file types and malformed input have fixed diagnostic codes.

Resolver version 2 treats a relative import with competing package and submodule bindings as ambiguous. The private index rebuilds the graph in a new cache partition on first use. Rebuild any version 1 graph from the pinned inputs before projecting it into a new snapshot. The Python extractor format is unchanged.

Markdown references and directory-scoped `AGENTS.md` are structural evidence. `DocumentLink` supplies explicit applicability and trust from the host. Documents cannot supply their own authority. The host owns requirements, authorization and interpretation of policy. An unrelated document has no authority from its filename or contents.

The optional `syntax_cache` is a private mutable mapping with string keys and JSON-compatible values. Entries contain per-blob syntax facts and binding identifiers but omit source bodies, literal values and host paths. The key binds extractor and runtime versions, parse limits, blob and test classification. The host must screen and partition cached syntax by trust and grant before persistence. Warm extraction verifies pinned bytes and recomputes collection relationships. Omit the cache for in-memory-only extraction.
