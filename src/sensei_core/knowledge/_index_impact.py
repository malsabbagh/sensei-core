"""Compare only graphs produced under one current consumer grant."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from ._records import Graph

_SCOPE_EDGES = {"policy", "adr", "instructions", "contract", "interface"}
_CALL_EDGES = {"call", "decorator"}
_PARTIAL = {
    "blob_unavailable", "byte_limit", "fact_limit", "file_limit", "git_unavailable", "graph_limit",
    "invalid_pin", "parse_limit", "resolution_limit", "unavailable_document",
}


@dataclass(frozen=True, order=True)
class FactChange:
    path: str
    added: tuple[str, ...]
    removed: tuple[str, ...]


@dataclass(frozen=True, order=True)
class UnknownEdge:
    revision: str
    path: str
    code: str
    fact_id: str


@dataclass(frozen=True)
class Impact:
    status: str
    changed_paths: tuple[str, ...] = ()
    changed_facts: tuple[FactChange, ...] = ()
    affected_paths: tuple[str, ...] = ()
    callers: tuple[str, ...] = ()
    tests: tuple[str, ...] = ()
    policy_ids: tuple[str, ...] = ()
    unknown_edges: tuple[UnknownEdge, ...] = ()


@dataclass(frozen=True)
class RefreshResult:
    graph: Graph
    report: dict
    impact: Impact


def _relations(graph, paths):
    return {
        (paths[e.source], paths[e.target], e.kind, e.source_fact, e.target_fact, e.span, e.trusted)
        for e in graph.reverse_edges
    }


def _facts(graph):
    return {file.path: {fact.id for fact in file.facts} for file in graph.files}


def compare(base_request, base, target_request, target):
    if base is None:
        return Impact("base_unavailable")
    base_paths = {file.id: file.path for file in base.files}
    target_paths = {file.id: file.path for file in target.files}
    old_relations = _relations(base, base_paths)
    new_relations = _relations(target, target_paths)
    old_facts, new_facts = _facts(base), _facts(target)
    paths = set(base_request.inventory) | set(target_request.inventory)
    changed = {
        path for path in paths
        if base_request.inventory.get(path) != target_request.inventory.get(path)
    }

    fact_changes = []
    for path in sorted(paths):
        before, after = old_facts.get(path, set()), new_facts.get(path, set())
        if before != after:
            fact_changes.append(FactChange(path, tuple(sorted(after - before)),
                                          tuple(sorted(before - after))))

    old_gaps = {(base_paths.get(g.file, ""), g.code, g.fact) for g in base.gaps}
    new_gaps = {(target_paths.get(g.file, ""), g.code, g.fact) for g in target.gaps}
    seeds = changed | {entry.path for entry in fact_changes}
    seeds.update(source for source, *_ in old_relations ^ new_relations)
    seeds.update(path for path, _, _ in old_gaps ^ new_gaps if path)

    relations = old_relations | new_relations
    dependents = defaultdict(set)
    for source, destination, kind, *_ in relations:
        dependents[destination].add(source)
        if kind in _SCOPE_EDGES and source in seeds:
            dependents[source].add(destination)
    affected = set(seeds)
    pending = list(seeds)
    while pending:
        for node in dependents[pending.pop()] - affected:
            affected.add(node)
            pending.append(node)

    callers, tests, policies = set(), set(), set()
    for source, destination, kind, fact, *_ in relations:
        if destination in affected:
            if kind in _CALL_EDGES:
                callers.add(source)
            elif kind == "test":
                tests.add(source)
            elif kind in _SCOPE_EDGES and fact:
                policies.add(fact)
    for file in (*base.files, *target.files):
        if file.path in affected:
            if file.kind == "test":
                tests.add(file.path)
            elif file.kind in {"policy", "adr", "instructions"}:
                policies.update(fact.id for fact in file.facts)
    unknown = tuple(sorted(
        UnknownEdge(revision, path, code, fact)
        for revision, gaps in (("base", old_gaps), ("target", new_gaps))
        for path, code, fact in gaps if not path or path in affected
    ))
    status = "incomplete" if any(
        code in _PARTIAL for _, code, _ in old_gaps | new_gaps
    ) else "available"
    return Impact(
        status, tuple(sorted(changed)), tuple(fact_changes), tuple(sorted(affected)),
        tuple(sorted(callers)), tuple(sorted(tests)), tuple(sorted(policies)), unknown,
    )
