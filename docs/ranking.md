# Rank local evidence

Supply the graph, candidates issued from its pinned files, the host's explicit approved IDs, and any mandatory IDs. A candidate must match the graph's path, blob and whole-file evidence digest before its content can influence rank. A required item survives the optional count limit. Missing or denied required IDs yield a pathless `mandatory_unavailable` gap.

```python
from sensei_core.context import Candidate, RankBudget, RankPolicy, TaskSignals, rank_evidence

result = rank_evidence(
    role="implementation",
    profile="bug",
    task="Correct the total computed by checkout.submit.",
    graph=graph,
    candidates=(Candidate.from_file(file) for file in graph.files),
    mandatory_ids=required_evidence_ids,
    policy=RankPolicy(frozenset(approved_evidence_ids)),
    budget=RankBudget(max_optional=8),
    signals=TaskSignals(symbols=("checkout.submit",)),
)
print(result.ordered_ids)
print([gap.code for gap in result.gaps])
```

Profiles are `bug`, `feature`, `refactor`, `architecture_repair`, `performance` and `regression`. Roles are `planning`, `implementation`, `review` and `test_design`. Unknown names use generic weights. `TaskSignals` can supply explicit paths, qualified symbols, acceptance criteria, failure locations and approved finding IDs. The host may provide screened lexical terms with approved candidates. Output includes weighted component scores, fixed reason codes, related approved IDs, pinned evidence metadata and coverage gaps. Ranking version 1 sorts equal scores by relative path and evidence ID.

The bounded dependency search follows forward and reverse static links. A high-degree peer can contribute evidence without expanding the walk through all of its neighbors. Applicable documents and linked tests contribute independent scores. Only the host establishes mandatory evidence and trust. Opt-in history requires exact agreement with the graph's commit and tree. History input uses bounded counts and contains no commit messages. Packing and final evidence sufficiency are separate host stages.

## K0 synthetic comparison

The test adapter uses the frozen full-scope request and applies K4 ranking to its allowlisted candidates. K0's original synthetic preflight owns its decision. The benchmark is retrieval evidence only and makes zero model calls. Rank positions count from one and refer to the selected list.

| Case | Required recall | Distractors before → after | Selected rank change |
| --- | --- | --- | --- |
| Cache | 100% | 1 → 1 | `test_cache.py` 3 → 2 |
| Capacity | 100% | 0 → 0 | `format.md` 1 → 1 |
| Expiry | 100% | 1 → 0 | `test_expiry.py` 4 → 1 |
| Feed | 100% | 1 → 0 | `test_feed.py` 5 → 1 |
| Imports | 100% | 0 → 0 | `entry.py` 3 → 1 |
| Missing peer | 50% | 1 → 0 | `test_expiry.py` 3 → 1 |
| North retry | 100% | 1 → 0 | `service.py` 5 → 1 |
| Rounding | 100% | 1 → 0 | `test_money.py` 4 → 1 |
| South retry | 100% | 1 → 0 | `service.py` 5 → 1 |
| West retry | 100% | 1 → 0 | `service.py` 5 → 1 |

The three retry cases place the target, policy, test, upstream gateway and retry owner in the first five positions. The unavailable clock remains an unmet obligation. The cache case still selects `cache_ui.py`. Run the test harness for all per-item rank changes.

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/src:$PWD/tests" python -B -c \
  'import json; from test_k4 import compare_k0; print(json.dumps(compare_k0(), indent=2))'
```
