# K8 semantic retrieval evaluation

Defer dense retrieval and learned reranking. Sentence Transformers and an approved pinned local encoder were unavailable. No model, tokenizer, model revision or license was qualified. The optional experiment adds no runtime dependency or cache to Core. The synthetic comparisons exercise scope, budget, ranking and privacy behavior.

## Frozen cases and decisions

The harness verifies the SHA-256 of `evaluation/knowledge/semantic-fixtures.json` before indexing. Five held-out cases cover a vocabulary mismatch, an abbreviation, a renamed concept, an ambiguous term and a same-name distractor. Cases include one host-mandated contract and one relevant target. Every method admits the same pinned source candidates, keeps the contract first and uses a two-file, 300-byte budget for the complete canonical preview. The fixture labels are read for scoring after selection.

| Method | Target recall | Distractors | False holds |
| --- | ---: | ---: | ---: |
| K4 lexical and graph | 2/5 | 3 | 0 |
| Synthetic dense | 3/5 | 2 | 0 |
| Synthetic reciprocal-rank fusion | 1/5 | 4 | 0 |
| Synthetic shortlist with graph reranking | 2/5 | 3 | 0 |

The abbreviation and renamed cases illustrate the shape of a lexical miss. The hand-authored vectors put the target first in dense-only retrieval. Fusion instead favors the competing candidate with both a lexical position and a dense position. In the same-name case, deterministic dense ties put the archive first until the reranker recovers the qualified symbol from the same shortlist. These are fixture-design outcomes. Model accuracy and downstream coding outcomes remain unmeasured.

## Permission and retention boundary

The fixture encoder receives the exact P3-sealed JSON bytes for corpus and query text. The experiment requires identity-equivalent clean inputs. The privacy gate excludes a blocked file before its bytes reach the encoder and holds a blocked query. A missing mandatory item or a mandatory byte overflow holds selection before encoding. The privacy boundary also screens embedding responses and the in-memory cache write. A missing encoder returns only the unchanged K4 ordering and budget decision.

Rows are ephemeral and partition by repository, authorization and privacy policy, tree pin, synthetic encoder/frozen fixture identity, preprocessing version and the individual file's approved path and SHA-256. A new scope or pinned revision evicts the old partition for that repository. Every invocation removes deleted or unapproved source bindings and expires rows after four experiment ticks. The cache caps stored vectors at 24 and writes no persistent data. Callers supply the current scope from their approved repository and bind the repository identity themselves. Unit fixtures cover cross-project isolation, revocation, changed content, deletion, TTL expiry, exact budget handling, sensitive inputs and missing encoder fallback.

## Reproduce

From the Core checkout with Python 3.13 and local Git, run the source-only evaluator. Each case creates a temporary local synthetic repository and removes it when finished.

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/src" python3.13 -B evaluation/knowledge/semantic.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/src" python3.13 -B -m unittest discover -s tests -p test_k8.py
```

Cold and warm runs return identical selected pinned identities. On arm64 macOS with Python 3.13.12, the traced median cold synthetic index time was 3.56 ms and the median warm index lookup time was 10.2 µs. Median cold query and synthetic ranking took 0.94 ms. The largest traced Python peak was 34,897 bytes and the largest encoded vector payload per case was 14 bytes, excluding the Python container overhead. The maximum packed preview was 180 bytes. The run made zero provider calls. These timings include the synthetic privacy adapters and tracing overhead.

A future encoder trial needs the operator-approved weights and tokenizer, exact model revision and artifact digests, local runtime, license and resource budget. Run that trial on these fixed cases and separately assess model quality, native runtime memory and actual downstream outcomes. Revert the source-only evaluator, fixture, focused tests and this document to remove the experiment.
