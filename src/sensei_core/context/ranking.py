"""Rank pinned authorized observations without granting evidence authority."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import asdict, dataclass, fields

from sensei_core.knowledge import File, Gap, Graph

_VERSION = 1
_TOKEN = re.compile(r"[\w.-]+(?:/[\w.-]+)*")
_WORD = re.compile(r"[^\W_]+")
_STOP = frozenset(
    ["a", "an", "against", "and", "are", "as", "at", "be", "by", "can", "check", "for", "from", "in", "include", "into", "is", "it", "its", "of", "on", "or", "md", "only", "py", "pyi", "rst", "the", "to", "txt", "uses", "using", "was", "when", "while", "with", "without"]
)
_SOURCE_KINDS = frozenset({"python", "test", "interface"})
_RELATION_PRIORITY = {"call": 0, "test": 1, "import": 2, "decorator": 3}
_APPLICABILITY = frozenset({"policy", "contract", "instructions", "adr", "interface", "document_reference"})


@dataclass(frozen=True)
class Candidate:
    id: str
    path: str
    blob: str
    evidence_digest: str | None
    search_terms: tuple[str, ...] = ()

    @classmethod
    def from_file(cls, file: File, *, search_terms: tuple[str, ...] = ()) -> Candidate:
        return cls(file.id, file.path, file.blob, file.evidence_digest, search_terms)


@dataclass(frozen=True)
class TaskSignals:
    paths: tuple[str, ...] = ()
    symbols: tuple[str, ...] = ()
    acceptance: tuple[str, ...] = ()
    failure_paths: tuple[str, ...] = ()
    finding_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class HistorySignal:
    id: str
    commit: str
    tree: str
    count: int


@dataclass(frozen=True)
class RankPolicy:
    allowed_ids: frozenset[str]
    allow_history: bool = False


@dataclass(frozen=True)
class RankBudget:
    max_optional: int = 24
    max_seeds: int = 16
    max_distance: int = 3
    max_fanout: int = 12
    max_visits: int = 128


@dataclass(frozen=True)
class Scores:
    explicit: int = 0
    symbol: int = 0
    dependency: int = 0
    test: int = 0
    applicability: int = 0
    lexical: int = 0
    history: int = 0

    @property
    def total(self) -> int:
        return sum(getattr(self, field.name) for field in fields(self))


# Multipliers apply to dependency, test, applicability, lexical and history, in that order.
_PROFILES = {
    "bug": (12, 6, 4, 2, 1),
    "feature": (8, 5, 8, 3, 1),
    "refactor": (12, 5, 8, 2, 1),
    "architecture_repair": (14, 8, 14, 1, 1),
    "performance": (11, 6, 7, 3, 1),
    "regression": (10, 12, 5, 2, 1),
    "generic": (10, 6, 6, 2, 1),
}
_ROLE_ADJUSTMENT = {
    "planning": (0, 0, 3, 0, 0),
    "implementation": (2, 0, 0, 0, 0),
    "review": (1, 0, 3, 0, 0),
    "test_design": (0, 4, 0, 0, 0),
}
_MAX_BUDGET = {
    "max_optional": 1024,
    "max_seeds": 64,
    "max_distance": 8,
    "max_fanout": 64,
    "max_visits": 1024,
}
_DEFAULT_SIGNALS = TaskSignals()


@dataclass(frozen=True)
class RankedEvidence:
    id: str
    path: str
    blob: str
    evidence_digest: str | None
    status: str
    scores: Scores
    reasons: tuple[str, ...]
    related_ids: tuple[str, ...] = ()


@dataclass(frozen=True, order=True)
class Exclusion:
    id: str
    reason: str


@dataclass(frozen=True)
class Ranking:
    version: int
    role: str
    profile: str
    graph_identity: str
    required: tuple[RankedEvidence, ...]
    optional: tuple[RankedEvidence, ...]
    exclusions: tuple[Exclusion, ...]
    gaps: tuple[Gap, ...]

    @property
    def ordered_ids(self) -> tuple[str, ...]:
        return tuple(item.id for item in (*self.required, *self.optional))

    def to_dict(self) -> dict:
        return {**asdict(self), "ordered_ids": self.ordered_ids}


def _strings(values, *, count=128, size=512):
    return type(values) is tuple and len(values) <= count and all(
        type(value) is str and 0 < len(value) <= size for value in values
    )


def _words(text):
    for raw in _WORD.findall(text.lower()):
        if raw.isdecimal() or raw in _STOP or len(raw) < 2:
            continue
        # A small plural normalization handles words such as "keys" and "tests".
        yield raw[:-1] if len(raw) > 3 and raw.endswith("s") and not raw.endswith("ss") else raw


def _approved_files(graph, candidates, policy, task_words):
    by_id = {f.id: f for f in graph.files if f.id in policy.allowed_ids}
    visible = {}
    terms = defaultdict(set)
    for candidate in candidates:
        if type(candidate) is not Candidate or type(candidate.id) is not str:
            continue
        file = by_id.get(candidate.id)
        if file is None:
            continue
        if (
            type(candidate.path) is not str or type(candidate.blob) is not str
            or candidate.evidence_digest is not None and type(candidate.evidence_digest) is not str
            or (candidate.path, candidate.blob, candidate.evidence_digest) != (file.path, file.blob, file.evidence_digest)
        ):
            continue
        visible[file.id] = file
        if _strings(candidate.search_terms, size=128):
            for value in candidate.search_terms:
                terms[file.id].update(word for word in _words(value) if word in task_words)
    return dict(sorted(visible.items(), key=lambda item: (item[1].path, item[0]))), terms


def _task_matches(files, task, signals):
    all_text = "\n".join((task, *signals.acceptance))
    tokens = {part.rstrip(".") for part in _TOKEN.findall(all_text)}
    explicit_paths = {*tokens, *signals.paths, *signals.failure_paths}
    requested_symbols = set(signals.symbols)
    symbols = tokens | requested_symbols
    acceptance = set(_words(" ".join(signals.acceptance)))
    keywords = set(_words(all_text))
    explicit, symbol, inferred = {}, {}, {}
    definitions = {}
    for file in files.values():
        explicit[file.id] = int(file.path in explicit_paths or file.id in signals.finding_ids)
        names = {fact.name for fact in file.facts if fact.kind in {"class", "method", "function", "test"}}
        qualified = {f"{file.module}.{name}" for name in names} if file.module else set()
        definitions[file.id] = names | qualified
        symbol[file.id] = 2 if qualified & symbols else int(bool(names & requested_symbols))
        # Bare stems are weak signals and only seed fallback when no exact anchor is present.
        stem = file.path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        inferred[file.id] = int(stem in tokens and file.kind in _SOURCE_KINDS)
    return explicit, symbol, inferred, definitions, keywords, acceptance


def _relations(graph, files):
    adjacency, linked_tests, applicability = defaultdict(dict), defaultdict(set), defaultdict(dict)
    for edge in graph.edges:
        if edge.source == edge.target or edge.source not in files or edge.target not in files:
            continue
        if edge.kind in _RELATION_PRIORITY:
            priority = _RELATION_PRIORITY[edge.kind]
            for origin, peer in ((edge.source, edge.target), (edge.target, edge.source)):
                peers = adjacency[origin]
                peers[peer] = min(peers.get(peer, priority), priority)
            if files[edge.source].kind == "test":
                linked_tests[edge.source].add(edge.target)
        elif edge.kind in _APPLICABILITY:
            peers = applicability[edge.source]
            peers[edge.target] = peers.get(edge.target, False) or edge.trusted
    return adjacency, linked_tests, applicability


def _walk(files, adjacency, seeds, budget):
    distance = {seed: 0 for seed in seeds}
    parents = {}
    queue = deque(seeds)
    seed_ids = set(seeds)
    while queue and len(distance) < budget.max_visits:
        node = queue.popleft()
        if distance[node] >= budget.max_distance:
            continue
        links = adjacency[node]
        # Hub evidence can rank, but incidental hubs cannot expand the search.
        if node not in seed_ids and len(links) > budget.max_fanout:
            continue
        neighbors = sorted(links, key=lambda peer: (links[peer], files[peer].path, peer))
        for peer in neighbors[:budget.max_fanout]:
            if peer in distance:
                continue
            distance[peer] = distance[node] + 1
            parents[peer] = node
            queue.append(peer)
            if len(distance) == budget.max_visits:
                break
    return distance, parents


def _history(graph, files, policy, history):
    signals = {}
    if policy.allow_history:
        for item in history:
            if (
                type(item) is HistorySignal and type(item.id) is str and item.id in files
                and item.commit == graph.snapshot.commit and item.tree == graph.snapshot.tree
                and type(item.count) is int and item.count > 0
            ):
                signals[item.id] = max(signals.get(item.id, 0), min(item.count, 3))
    return signals


def _related(peers, distance, files):
    return sorted(set(peers) & distance.keys(), key=lambda key: (distance[key], files[key].path, key))


def _score_files(files, graph, terms, signals, task, mandatory, budget, policy, history, weights):
    explicit, symbols, inferred, definitions, keywords, acceptance = _task_matches(files, task, signals)
    seeds = [key for key in files if explicit[key] or symbols[key] or key in mandatory]
    if not seeds:
        seeds = [key for key in files if inferred[key]]
    seeds.sort(key=lambda key: (-explicit[key], -symbols[key], key not in mandatory, files[key].path, key))
    adjacency, tests, applicability = _relations(graph, files)
    distance, parents = _walk(files, adjacency, seeds[:min(budget.max_seeds, budget.max_visits)], budget)
    historic = _history(graph, files, policy, history)
    dependency_weight, test_weight, policy_weight, lexical_weight, history_weight = weights
    rows = {}
    for key, file in files.items():
        terms_here = terms[key] | set(_words(" ".join((file.path, *sorted(definitions[key])))))
        lexical = min(6, len(terms_here & keywords)) + min(2, len(terms_here & acceptance))
        depth = distance.get(key)
        dependency = max(0, 6 - depth) if depth else 0
        test_peers = _related(tests.get(key, ()), distance, files)
        test = max(1, 4 - distance[test_peers[0]]) if test_peers else 0
        links = applicability.get(key, {})
        document_peers = _related(links, distance, files)
        applicable = max((max(1, 4 - distance[p]) + 2 * links[p] for p in document_peers), default=0)
        scores = Scores(
            explicit=150 * explicit[key], symbol=60 * symbols[key], dependency=dependency_weight * dependency,
            test=test_weight * test, applicability=policy_weight * applicable,
            lexical=lexical_weight * lexical + 3 * inferred[key], history=history_weight * historic.get(key, 0),
        )
        reasons = ("required",) if key in mandatory else ()
        reasons += tuple(field.name for field in fields(scores) if getattr(scores, field.name))
        if file.status != "covered":
            reasons += ("incomplete_coverage",)
        related = [parents[key]] if key in parents else []
        related.extend(test_peers)
        related.extend(document_peers)
        rows[key] = RankedEvidence(key, file.path, file.blob, file.evidence_digest, file.status,
                                   scores, reasons, tuple(dict.fromkeys(related))[:budget.max_fanout])
    return rows


def rank_evidence(
    *,
    role: str,
    task: str,
    candidates: Iterable[Candidate],
    mandatory_ids: Iterable[str],
    graph: Graph,
    budget: RankBudget,
    policy: RankPolicy,
    profile: str = "generic",
    signals: TaskSignals = _DEFAULT_SIGNALS,
    history: Iterable[HistorySignal] = (),
) -> Ranking:
    """Apply authorization and pinned provenance before ranking any evidence."""
    if type(policy) is not RankPolicy or type(policy.allowed_ids) is not frozenset or type(policy.allow_history) is not bool:
        raise ValueError("invalid_rank_policy")
    if type(graph) is not Graph:
        raise ValueError("invalid_rank_graph")
    if (
        type(budget) is not RankBudget or vars(budget).keys() != _MAX_BUDGET.keys()
        or any(type(value) is not int or not int(name != "max_optional") <= value <= _MAX_BUDGET[name]
               for name, value in vars(budget).items())
    ):
        raise ValueError("invalid_rank_budget")
    if type(task) is not str or len(task) > 8192 or type(signals) is not TaskSignals or not all(
        _strings(value) for value in vars(signals).values()
    ):
        raise ValueError("invalid_rank_task")
    if isinstance(mandatory_ids, (str, bytes)):
        raise TypeError("invalid_mandatory_ids")
    role = role if type(role) is str and role in _ROLE_ADJUSTMENT else "generic"
    profile = profile if type(profile) is str and profile in _PROFILES else "generic"
    weights = tuple(a + b for a, b in zip(_PROFILES[profile], _ROLE_ADJUSTMENT.get(role, (0,) * 5)))
    task_words = set(_words(" ".join((task, *signals.acceptance))))
    files, terms = _approved_files(graph, candidates, policy, task_words)
    mandatory = set()
    unavailable = False
    for key in mandatory_ids:
        if type(key) is str and key in files:
            mandatory.add(key)
        else:
            unavailable = True
    gaps = {gap for gap in graph.gaps if not gap.file or gap.file in files}
    if unavailable:
        gaps.add(Gap("mandatory_unavailable"))
    rows = _score_files(files, graph, terms, signals, task, mandatory, budget, policy, history, weights)
    required, optional, exclusions = [], [], []
    for row in sorted(rows.values(), key=lambda item: (-item.scores.total, item.path, item.id)):
        if row.id in mandatory:
            required.append(row)
        elif row.scores.total == 0:
            exclusions.append(Exclusion(row.id, "no_relevance"))
        elif len(optional) >= budget.max_optional:
            exclusions.append(Exclusion(row.id, "optional_limit"))
        else:
            optional.append(row)
    return Ranking(_VERSION, role, profile, graph.identity, tuple(required), tuple(optional),
                   tuple(sorted(exclusions)), tuple(sorted(gaps)))
