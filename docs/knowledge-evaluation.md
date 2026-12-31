# K6 evidence component decisions

Keep the standard-library AST extractor, K4 lexical signals and bounded dependency traversal. On the eight held-out K0 cases, the measured SQLite FTS5 BM25 candidate lost required retry evidence. The personalized PageRank prototype recovered no additional required evidence and took longer than bounded traversal. Tree-sitter, external SCIP producers and NetworkX remain unqualified.

| Component | Decision | Evidence |
| --- | --- | --- |
| Python AST and qualified resolution | Retain | Identical cold and warm pinned graphs. Static imports, aliases and direct relationships remain reproducible. A missing clock and the ambiguous parser import remain explicit gaps. |
| SQLite FTS5 BM25 | Reject this configuration | SQLite 3.50.4 FTS5 was available, but BM25 lost one of five required groups in each of three retry cases at the same selection count. |
| Personalized PageRank | Reject this configuration | The fixed-point, 24-iteration prototype matched bounded traversal's required recall on every case. It expanded through the high-degree fixture hub while bounded traversal stopped at the hub. |
| Tree-sitter Python and TypeScript | Defer | The runtime and both language grammars were absent. Spans, incremental parity, grammar mismatches, compatibility and footprint remain unverified. |
| SCIP producer and decoder | Defer | A synthetic preflight rejected stale pins, unauthorized files and unknown producers. No producer, SCIP protobuf decoding or symbol mapping was qualified. |
| NetworkX | Defer | The distribution was absent. The standard-library PageRank prototype provides local algorithm evidence. NetworkX's version-specific behavior, dependencies and footprint remain unverified. |

## Reproduction and measured cost

Run the source-only experiment from a Core checkout on Python 3.13.12 with local Git. The published run used arm64 macOS and runtime SQLite 3.50.4 with built-in FTS5. The program records the runtime environment and any installed candidate package versions. Other platforms and Python builds have unverified FTS5 availability until the virtual-table probe succeeds. The probe never loads SQLite plugins. Externally distributed package licenses, wheel matrices and install footprints remain unverified for absent dependencies.

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/src" python3.13 -B evaluation/knowledge/compare.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/src" python3.13 -B -m unittest discover -s tests -p test_k6.py
```

The experiment uses only K0's literal held-out split. Approved metadata consists of scoped paths, symbol names and terms generated from allowed synthetic fixture text. All selectors share K0's pinned revisions, scope, count limit and frozen scoring. The scorer is the only component that reads expected obligations before scoring. The final report uses those obligations to count distractors. K0's existing local preflight provides the case decisions. The experiment makes zero model calls.

| Ranker | K0 passes | Distractors | Cold median | Warm median | Peak traced Python memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| K4 combined | 8/8 | 1 | 705 µs | 577 µs | 16,734 B |
| Lexical overlap | 8/8 | 4 | 38 µs | 8 µs | 944 B |
| FTS5 BM25 | 5/8 | 4 | 109 µs | 49 µs | 1,678 B |
| Bounded traversal | 6/8 | 0 | 34 µs | 7 µs | 1,368 B |
| Fixed-point PageRank | 6/8 | 0 | 391 µs | 335 µs | 2,464 B |

K4 recovered every available required group. Absolute required recall for the missing-peer case was 50% across all five rankers. The two graph-only candidates recovered 50% on Cache and 25% on Imports. Every measured candidate selected zero forbidden paths. FTS5 allocated 24,576 bytes per in-memory fixture database and had a 321 µs median index-build cost in addition to query latency. There are no additional packages in the local candidates and no retained database files. SQLite native allocations are outside the Python memory column.

Pinned AST graph builds had cold and warm medians of 169.7 and 166.0 ms. Separate in-memory measurements had a 1.14 ms median for Python syntax collection and 36.9 µs for static reference resolution. They recorded 35 resolved and 20 unresolved references across the eight cases. Maximum traced Python memory was 142,429 B for cold graph building, 52,642 B for isolated syntax, and 472 B for isolated resolution. Warm graph builds reuse cached syntax and recheck pinned blobs and collection relationships. These measurements include tracing overhead and describe a small local sample.

## Second language adapter

The synthetic TypeScript package under `evaluation/knowledge/typescript/` imports `normalize` from a second module using an alias. A future optional adapter should receive one approved blob and its path, emit K1-compatible definitions with UTF-8 spans and syntax diagnostics, and feed static references to the same authorization and graph-validation boundary. The experiment should test a reparse after editing the method signature, a malformed edit that produces an error node and a narrower scope without the imported module. Compare incremental output with a cold parse using the exact same pins and grammar version. Approve any external grammar separately before execution. Static alias evidence describes a source relationship.

A SCIP adapter must first verify producer provenance and the commit, tree, path, blob and grant bindings. `check_scip_receipt` demonstrates the boundary with a bounded synthetic JSON sidecar. A conforming SCIP decoder, verified producer identity and real symbol and occurrence comparisons remain required before adopting imported evidence.

K6 lives under `evaluation/` and preserves the Core wheel contents. To roll back the experiment, revert the evaluation, fixture, test and documentation changes together.
