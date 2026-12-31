"""Source-only offline comparisons on the frozen K0 evaluation split."""

from __future__ import annotations

import json
import platform
import re
import sqlite3
import sys
import tracemalloc
from collections import defaultdict, deque
from collections.abc import Callable
from contextlib import closing
from importlib import metadata
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from sensei_core.benchmark import Selection, full_scope, run
from sensei_core.benchmark.histories import build_history
from sensei_core.context import Candidate, RankBudget, RankPolicy, rank_evidence
from sensei_core.knowledge import DocumentLink, build_graph
from sensei_core.knowledge._python import Resolver, collect

_WORD = re.compile(r"[a-z][a-z0-9_]*")
_MAX_FILES = 256
_MAX_LINKS = 16_384
_SCALE = 1_000_000_000
_FANOUT = 12
_DISTANCE = 3
_ITERATIONS = 24
_METHODS = ("k4", "overlap", "fts5", "traversal", "pagerank")


class Unavailable(ValueError):
    """Fixed evaluation adapter status."""


def _tokens(text):
    return frozenset(_WORD.findall(text.lower()))


def safe_metadata(graph, allowed, annotations=None):
    """Lexical terms are issued only for exactly approved graph paths."""
    annotations = annotations or {}
    return {
        file.path: _tokens(" ".join((
            file.path, file.module or "", file.kind, *(fact.name for fact in file.facts),
            *annotations.get(file.path, ()),
        )))
        for file in graph.files
        if file.path in allowed
    }


def overlap_rank(terms, query):
    scores = {path: len(words & query) for path, words in terms.items()}
    return tuple(sorted((path for path, score in scores.items() if score), key=lambda p: (-scores[p], p)))


class FtsIndex:
    """Use only the SQLite runtime's compiled FTS5 support."""

    def __init__(self, connection, terms):
        self.connection = connection
        try:
            connection.execute("CREATE VIRTUAL TABLE evidence USING fts5(path UNINDEXED, terms)")
        except sqlite3.OperationalError:
            raise Unavailable("fts5_unavailable") from None
        connection.executemany("INSERT INTO evidence VALUES (?, ?)", (
            (path, " ".join(sorted(words))) for path, words in sorted(terms.items())
        ))

    def rank(self, query):
        if not query:
            return ()
        # The caller supplies normalized lexer tokens. Build a literal MATCH expression.
        if not all(_WORD.fullmatch(word) for word in query):
            raise ValueError("invalid_fts_query")
        expression = " OR ".join(f'"{word}"' for word in sorted(query))
        return tuple(row[0] for row in self.connection.execute(
            "SELECT path FROM evidence WHERE evidence MATCH ? ORDER BY bm25(evidence), path", (expression,)
        ))

    def allocated_bytes(self):
        pages, = self.connection.execute("PRAGMA page_count").fetchone()
        size, = self.connection.execute("PRAGMA page_size").fetchone()
        return pages * size


def _neighbors(graph, allowed):
    by_id = {f.id: f.path for f in graph.files if f.path in allowed}
    links = defaultdict(set)
    seen = 0
    for edge in graph.edges:
        if edge.source in by_id and edge.target in by_id and edge.source != edge.target:
            seen += 1
            if seen > _MAX_LINKS:
                raise Unavailable("graph_limit")
            source, target = by_id[edge.source], by_id[edge.target]
            links[source].add(target)
            links[target].add(source)
    return {path: tuple(sorted(links[path])) for path in sorted(by_id.values())}


def _seeds(graph, allowed, task, query):
    candidates, weak = [], []
    for file in graph.files:
        if file.path not in allowed:
            continue
        if file.path in task or any(
            f"{file.module}.{fact.name}" in task for fact in file.facts
            if file.module and fact.kind in {"function", "method", "class", "test"}
        ):
            candidates.append(file.path)
        if Path(file.path).stem in query:
            weak.append(file.path)
    return tuple(sorted(candidates or weak))[:16]


def traversal_rank(neighbors, seeds):
    distance = {seed: 0 for seed in seeds}
    queue = deque(seeds)
    while queue:
        node = queue.popleft()
        if distance[node] >= _DISTANCE or len(neighbors[node]) > _FANOUT and node not in seeds:
            continue
        for neighbor in neighbors[node][:_FANOUT]:
            if neighbor not in distance:
                distance[neighbor] = distance[node] + 1
                queue.append(neighbor)
    return tuple(sorted(distance, key=lambda node: (distance[node], node)))


def _distribute(scores, paths, value):
    quotient, remainder = divmod(value, len(paths))
    for i, path in enumerate(paths):
        scores[path] += quotient + int(i < remainder)


def pagerank(neighbors, seeds):
    """Fixed-point personalized PageRank on the same scoped, bidirectional graph."""
    if not seeds:
        return ()
    scores = dict.fromkeys(neighbors, 0)
    _distribute(scores, seeds, _SCALE)
    for _ in range(_ITERATIONS):
        next_scores = dict.fromkeys(neighbors, 0)
        teleport = 0
        for path, paths in neighbors.items():
            mass = scores[path]
            if paths:
                propagated = 85 * mass // 100
                _distribute(next_scores, paths, propagated)
                teleport += mass - propagated
            else:
                teleport += mass
        _distribute(next_scores, seeds, teleport)
        scores = next_scores
    return tuple(sorted((path for path in scores if scores[path]), key=lambda p: (-scores[p], p)))


def _unique_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def check_scip_receipt(raw, graph, approved, producers):
    """Preflight an operator-verified sidecar before any future SCIP decoding."""
    if type(raw) is not bytes or len(raw) > 64 * 1024:
        return "invalid_receipt"
    try:
        value = json.loads(raw, object_pairs_hook=_unique_pairs)
        if type(value) is not dict or value.keys() != {"version", "producer", "commit", "tree", "files"}:
            return "invalid_receipt"
        if value["version"] != 1 or not isinstance(value["producer"], list) or len(value["producer"]) != 2:
            return "invalid_receipt"
        if not all(type(item) is str for item in value["producer"]):
            return "invalid_receipt"
        if tuple(value["producer"]) not in producers:
            return "producer_unavailable"
        if (value["commit"], value["tree"]) != (graph.snapshot.commit, graph.snapshot.tree):
            return "stale_snapshot"
        records = value["files"]
        if type(records) is not dict or len(records) > _MAX_FILES:
            return "invalid_receipt"
        permitted = {f.path: f.blob for f in graph.files if f.path in approved and f.status == "covered"}
        if any(path not in permitted or oid != permitted[path] for path, oid in records.items()):
            return "unavailable_evidence"
    except (ValueError, RecursionError, UnicodeError):
        return "invalid_receipt"
    return "validated_receipt"


def _measure(operation: Callable):
    # Python allocation peaks omit SQLite's native allocations. Collect timings
    # separately from K0's selector timing, which includes the whole adapter.
    tracemalloc.start()
    before = perf_counter_ns()
    try:
        result = operation()
        elapsed = perf_counter_ns() - before
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return result, {"elapsed_ns": elapsed, "python_peak_bytes": peak}


def _release(name):
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def components():
    with closing(sqlite3.connect(":memory:")) as connection:
        try:
            FtsIndex(connection, {})
            fts = "available"
        except Unavailable as failure:
            fts = str(failure)
    return {
        "python": sys.version.split()[0], "platform": sys.platform, "machine": platform.machine(),
        "sqlite": sqlite3.sqlite_version, "fts5": fts,
        "tree-sitter": _release("tree-sitter"), "tree-sitter-python": _release("tree-sitter-python"),
        "tree-sitter-typescript": _release("tree-sitter-typescript"), "networkx": _release("networkx"),
        "scip_producer": "not_qualified",
    }


def _docs(source, task):
    if "policy.txt" not in source:
        return ()
    policy = dict(line.split("=", 1) for line in source["policy.txt"].splitlines())
    applies = tuple(p for p in source if p in task or p == policy["owner"] + ".py")
    return (DocumentLink("policy.txt", applies, "policy", True),)



def _ast_phases(graph, source):
    covered = {f.path: f for f in graph.files if f.module and f.status == "covered"}
    modules = defaultdict(list)
    for path, file in covered.items():
        if file.kind != "interface":
            modules[file.module].append(path)

    def parse():
        return {
            path: collect(source[path], file.blob, file.kind == "test", graph.snapshot.limits)
            for path, file in covered.items()
        }

    parsed, parse_cost = _measure(parse)
    resolver = Resolver(modules, parsed)

    def resolve():
        return [resolver.resolve(path, covered[path].module, ref)[::2]
                for path, syntax in parsed.items() for ref in syntax.references]

    observations, resolution_cost = _measure(resolve)
    if any(path is not None and path not in covered for path, _ in observations):
        raise ValueError("resolution_scope")
    actual = {g.code for g in graph.gaps if g.fact}
    if {code for _, code in observations if code} != actual:
        raise ValueError("resolution_invariant")
    return {"syntax": parse_cost, "resolution": resolution_cost,
            "resolved": sum(path is not None for path, _ in observations),
            "unresolved": sum(bool(code) for _, code in observations)}


def run_comparison():
    environment = components()
    tasks = json.loads(files("sensei_core.benchmark").joinpath("tasks.json").read_bytes())
    reports, observations, parser = {}, {}, {}
    with TemporaryDirectory(prefix="sensei-k6-") as directory:
        root = Path(directory)
        repos = {}
        for case, spec in tasks.items():
            if spec["split"] != "evaluation":
                continue
            repo = root / case
            commit, tree, _ = build_history(repo, case)
            if (commit, tree) != (spec["revision"], spec["tree"]):
                raise ValueError("fixture_identity")
            repos[commit] = (case, repo)
        prepared = {}

        def select(request, method):
            case, repo = repos[request.revision]
            source = dict(request.candidates)
            allowed = set(source)
            count = max(4, len(allowed) - 1)
            if case not in prepared:
                kwargs = {"commit": request.revision, "tree": request.tree, "paths": allowed,
                              "documents": _docs(source, request.task), "syntax_cache": {}}
                graph, cold = _measure(lambda: build_graph(repo, **kwargs))
                again, warm = _measure(lambda: build_graph(repo, **kwargs))
                if graph != again or {f.path for f in graph.files} - allowed:
                    raise ValueError("extractor_invariant")
                parser[case] = {"cold": cold, "warm": warm, "gap_codes": sorted({g.code for g in graph.gaps}),
                                "cached_blobs": len(kwargs["syntax_cache"]), "persistent_bytes": 0,
                                **_ast_phases(graph, source)}
                prepared[case] = (request.tree, frozenset(allowed), graph)
            pinned_tree, pinned_paths, graph = prepared[case]
            if (request.tree, allowed) != (pinned_tree, pinned_paths):
                raise ValueError("comparison_scope_changed")
            annotations = {path: tuple(text.split()[:128]) for path, text in source.items()}
            terms = safe_metadata(graph, allowed, annotations)
            query = _tokens(request.task)
            neighbors = _neighbors(graph, allowed)
            seeds = _seeds(graph, allowed, request.task, query)
            operation = {
                "overlap": lambda: overlap_rank(terms, query),
                "traversal": lambda: traversal_rank(neighbors, seeds),
                "pagerank": lambda: pagerank(neighbors, seeds),
            }
            if method == "fts5":
                with closing(sqlite3.connect(":memory:")) as connection:
                    index, create = _measure(lambda: FtsIndex(connection, terms))
                    order, cold = _measure(lambda: index.rank(query))
                    again, warm = _measure(lambda: index.rank(query))
                    costs = {"cold": cold, "warm": warm, "build": create,
                             "in_memory_database_bytes": index.allocated_bytes()}
            else:
                if method == "k4":
                    def rank():
                        candidates = [Candidate.from_file(f, search_terms=annotations[f.path])
                                      for f in graph.files if f.path in allowed]
                        ranking = rank_evidence(
                            role=request.role, task=request.task, profile=request.profile, candidates=candidates,
                            mandatory_ids=(), graph=graph, budget=RankBudget(max_optional=count),
                            policy=RankPolicy(frozenset(item.id for item in candidates)),
                        )
                        return tuple(row.path for row in ranking.optional)
                    operation[method] = rank
                order, cold = _measure(operation[method])
                again, warm = _measure(operation[method])
                costs = {"cold": cold, "warm": warm}
            if order != again or set(order) - allowed:
                raise ValueError("ranking_invariant")
            observations[(case, method)] = (order[:count], costs)
            preflight = full_scope(request)
            return Selection(order[:count], preflight.decision, preflight.reason)

        for method in _METHODS:
            if method == "fts5" and environment[method] != "available":
                reports[method] = {"status": "fts5_unavailable", "cases": []}
                continue
            results = run(lambda request, which=method: select(request, which), split="evaluation")
            reports[method] = {"status": "measured", "cases": results["cases"]}

    # Oracle data participates solely in post-run reporting.
    oracles = json.loads(files("sensei_core.benchmark").joinpath("oracles.json").read_bytes())
    for method, report in reports.items():
        measured = []
        for row in report["cases"]:
            case = row["case"]
            order, costs = observations[(case, method)]
            oracle = oracles[case]
            relevant = set(oracle["optional"]).union(*oracle["required"])
            measured.append({
                "case": case, "passed": row["passed"], "mandatory_recall": row["mandatory_recall"],
                "forbidden_selections": row["forbidden_selections"], "distractors": len(set(order) - relevant),
                "selected": order, "costs": costs,
            })
        report["cases"] = measured
    return {"version": 1, "split": "evaluation", "environment": environment, "ast": parser, "ranking": reports}


if __name__ == "__main__":
    print(json.dumps(run_comparison(), indent=2, sort_keys=True))
