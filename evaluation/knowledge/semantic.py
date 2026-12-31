"""Synthetic semantic retrieval contract evaluation. No model is loaded."""

from __future__ import annotations

import json
import tracemalloc
from dataclasses import dataclass
from hashlib import sha256
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from sensei_core.benchmark.histories import _git
from sensei_core.context import Candidate, RankBudget, RankPolicy, rank_evidence
from sensei_core.knowledge import build_graph
from sensei_core.privacy import Boundary, PrivacyError, PrivacySession, require_clean

_FIXTURE_DIGEST = "f0d95b8319b78db4848fecfdef316ff1e5e6717e7435bbddbb2387a1fd30576f"
_ENCODER = f"synthetic-fixture-v1:{_FIXTURE_DIGEST}"
_PREPROCESSING = 1
_METHODS = ("lexical_graph", "synthetic_dense", "synthetic_hybrid", "synthetic_reranked")
_MAX_FILES = 24
_TTL = 4


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def _hash(value):
    return sha256(_json(value)).hexdigest()


def _vector(value):
    if type(value) is not list or len(value) != 3 or any(type(n) is not int or abs(n) > 1024 for n in value):
        raise ValueError("invalid_synthetic_vector")
    return tuple(value)


@dataclass(frozen=True)
class Partition:
    repository: str
    authorization: str
    tree: str
    encoder: str = _ENCODER
    preprocessing: int = _PREPROCESSING


class VectorIndex:
    """Ephemeral experiment state scoped by current sources and grant."""

    def __init__(self):
        self._partitions = {}

    def reconcile(self, partition, available, tick):
        for key, values in list(self._partitions.items()):
            if key.repository == partition.repository and key != partition:
                del self._partitions[key]
                continue
            for source, (_, deadline) in list(values.items()):
                if deadline <= tick or key == partition and source not in available:
                    del values[source]
            if not values:
                del self._partitions[key]

    def get(self, partition, source):
        row = self._partitions.get(partition, {}).get(source)
        return row[0] if row else None

    def store(self, partition, source, vector, tick):
        if self.get(partition, source) is None and sum(map(len, self._partitions.values())) >= _MAX_FILES:
            raise ValueError("synthetic_cache_capacity")
        self._partitions.setdefault(partition, {})[source] = (vector, tick + _TTL)

    def vector_bytes(self, partition):
        return sum(len(_json(row[0])) for row in self._partitions.get(partition, {}).values())


def _local_call(boundary, channel, packet, adapter, *, privacy_policy):
    # Identity-bound evidence is eligible only when the original needs no treatment.
    require_clean(packet, policy=privacy_policy)
    context = {"route": "k8-fixture", "attempt": 1}
    prepared = boundary.prepare(channel, packet, capacity=16384, **context)
    return boundary.dispatch(prepared, channel=channel, sink=adapter, response_capacity=4096, **context)


def _embedded(boundary, encoder, text, *, privacy_policy):
    outcome = _local_call(boundary, "embedding", {"text": text}, encoder, privacy_policy=privacy_policy)
    value = json.loads(outcome.response.body)
    if type(value) is not dict or value.keys() != {"coordinates"}:
        raise ValueError("invalid_synthetic_vector")
    return _vector(value["coordinates"])


def _pinned_sources(graph, path_grant, source, privacy_policy):
    available = {}
    for file in graph.files:
        if file.path not in path_grant or file.path not in source or file.status != "covered":
            continue
        text = source[file.path]
        if type(text) is not str or len(text.encode()) > 8192:
            continue
        if sha256(text.encode()).hexdigest() != file.evidence_digest:
            continue
        try:
            require_clean({"path": file.path, "text": text}, policy=privacy_policy)
        except PrivacyError:
            continue
        available[file.path] = file, text
    return available


def _cap(order, mandatory, available, count, budget):
    def size(items):
        return len(_json({"files": [{"path": path, "text": available[path][1]} for path in items]}))

    if any(path not in available for path in mandatory) or len(mandatory) > count:
        return {"decision": "hold", "ids": (), "paths": (), "bytes": 0}
    chosen = list(mandatory)
    if size(chosen) > budget:
        return {"decision": "hold", "ids": (), "paths": (), "bytes": 0}
    for path in order:
        if len(chosen) == count:
            break
        if path not in chosen and size([*chosen, path]) <= budget:
            chosen.append(path)
    return {"decision": "allow", "ids": tuple(available[path][0].id for path in chosen),
            "paths": tuple(chosen), "bytes": size(chosen)}


def _rank_dense(vectors, query):
    return sorted(vectors, key=lambda path: (-sum(a * b for a, b in zip(vectors[path], query)), path))


def _hybrid(lexical, dense):
    scores = dict.fromkeys((*lexical, *dense), 0)
    for ranking in (lexical, dense):
        for index, path in enumerate(ranking, 1):
            scores[path] += 1000 // (10 + index)
    return sorted(scores, key=lambda path: (-scores[path], path))


def evaluate_case(
    *, graph, repository, authorization, path_grant, source, task, mandatory,
    count, budget, cache, tick, encoder=None, privacy_policy=None,
):
    """Compare methods over the same pinned authorized candidates and packing proxy."""
    if (
        type(path_grant) is not frozenset or not 0 < len(path_grant) <= _MAX_FILES
        or any(type(path) is not str for path in path_grant)
        or type(mandatory) is not tuple or any(type(path) is not str for path in mandatory)
        or len(set(mandatory)) != len(mandatory)
        or type(count) is not int or not 0 < count <= _MAX_FILES
        or type(budget) is not int or not 128 <= budget <= 16384
        or type(tick) is not int or tick < 0
        or any(type(value) is not str or not value or len(value) > 64 for value in (repository, authorization))
    ):
        raise ValueError("invalid_semantic_experiment")
    partition = Partition(repository, _hash((authorization, sorted(path_grant), privacy_policy)), graph.snapshot.tree)
    available = _pinned_sources(graph, path_grant, source, privacy_policy)
    keys = {path: (path, file.evidence_digest) for path, (file, _) in available.items()}
    cache.reconcile(partition, set(keys.values()), tick)
    try:
        require_clean({"text": task}, policy=privacy_policy)
    except PrivacyError:
        return {"snapshot": graph.snapshot.tree, "status": "privacy_hold", "methods": {}}
    started = perf_counter_ns()
    required_ids = {available[path][0].id for path in mandatory if path in available}
    candidates = tuple(Candidate.from_file(f, search_terms=tuple(text.split()[:128])) for f, text in available.values())
    ranking = rank_evidence(
        role="implementation", task=task, profile="bug", candidates=candidates,
        mandatory_ids=required_ids, graph=graph, budget=RankBudget(max_optional=_MAX_FILES),
        policy=RankPolicy(frozenset(c.id for c in candidates)),
    )
    lexical = [item.path for item in ranking.optional]
    timings = {"lexical_ns": perf_counter_ns() - started}
    methods = {"lexical_graph": _cap(lexical, mandatory, available, count, budget)}
    if encoder is None:
        return {"snapshot": graph.snapshot.tree, "status": "encoder_unavailable", "methods": methods,
                "timings": timings, "vector_bytes": cache.vector_bytes(partition), "cache_misses": 0}
    if methods["lexical_graph"]["decision"] == "hold":
        methods = dict.fromkeys(_METHODS, methods["lexical_graph"])
        return {"snapshot": graph.snapshot.tree, "status": "mandatory_hold", "methods": methods,
                "timings": timings, "vector_bytes": cache.vector_bytes(partition), "cache_misses": 0}
    vectors = {}
    misses = 0
    with PrivacySession(policy=privacy_policy) as session:
        boundary = Boundary(session)
        started = perf_counter_ns()
        for path, key in keys.items():
            if path in mandatory:
                continue
            item = cache.get(partition, key)
            if item is None:
                misses += 1
                item = _embedded(boundary, encoder, available[path][1], privacy_policy=privacy_policy)

                def sink(data, *, binding=key):
                    cache.store(partition, binding, _vector(json.loads(data)["coordinates"]), tick)

                _local_call(boundary, "cache", {"coordinates": list(item)}, sink, privacy_policy=privacy_policy)
            vectors[path] = item
        timings["index_ns"] = perf_counter_ns() - started
        started = perf_counter_ns()
        query = _embedded(boundary, encoder, task, privacy_policy=privacy_policy)
    dense = _rank_dense(vectors, query)
    hybrid = _hybrid(lexical, dense)
    shortlist = hybrid[:count]
    graph_score = {item.path: item.scores.dependency + item.scores.explicit + item.scores.symbol
                   for item in ranking.optional}
    reranked = sorted(shortlist, key=lambda path: (-graph_score.get(path, 0), shortlist.index(path)))
    timings["query_ns"] = perf_counter_ns() - started
    for method, order in zip(_METHODS[1:], (dense, hybrid, reranked)):
        methods[method] = _cap(order, mandatory, available, count, budget)
    return {"snapshot": graph.snapshot.tree, "status": "synthetic_only", "methods": methods, "timings": timings,
            "vector_bytes": cache.vector_bytes(partition), "cache_misses": misses}


def _fixture(path, source):
    path.mkdir()
    _git(path, "init", "--quiet", "--bare", "--template=", "--object-format=sha1", "-b", "main")
    packet = bytearray(b"commit refs/heads/main\ncommitter Fixture <fixture@example.invalid> 1700000000 +0000\n"
                       b"data 7\nfixture\ndeleteall\n")
    for name, text in sorted(source.items()):
        data = text.encode()
        packet.extend(f"M 100644 inline {name}\ndata {len(data)}\n".encode() + data + b"\n")
    _git(path, "fast-import", "--quiet", "--done", payload=bytes(packet) + b"\ndone\n")
    return tuple(_git(path, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines())


def _fixtures():
    raw = Path(__file__).with_name("semantic-fixtures.json").read_bytes()
    if sha256(raw).hexdigest() != _FIXTURE_DIGEST:
        raise ValueError("semantic_corpus_identity")
    return json.loads(raw)


def run_synthetic():
    fixture = _fixtures()
    rows = {}
    with TemporaryDirectory(prefix="sensei-k8-") as name:
        for case, spec in sorted(fixture["cases"].items()):
            root = Path(name) / case
            source = {name: f["text"] for name, f in spec["files"].items()}
            vectors = {f["text"]: f["vector"] for f in spec["files"].values()} | {spec["task"]: spec["query"]}
            commit, tree = _fixture(root, source)
            graph = build_graph(root, commit=commit, tree=tree, paths=source)

            def encoder(data, *, fixture_vectors=vectors):
                return {"coordinates": fixture_vectors[json.loads(data)["text"]]}

            args = {
                "graph": graph, "repository": case, "authorization": "fixture", "path_grant": frozenset(source),
                "source": source, "task": spec["task"], "mandatory": ("contract.md",),
                "count": fixture["limits"]["count"], "budget": fixture["limits"]["bytes"], "cache": VectorIndex(),
            }
            tracemalloc.start()
            try:
                cold = evaluate_case(**args, tick=1, encoder=encoder)
                warm = evaluate_case(**args, tick=2, encoder=encoder)
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            fallback = evaluate_case(**args, tick=2)
            if cold["methods"] != warm["methods"] or fallback["methods"]["lexical_graph"] != cold["methods"]["lexical_graph"]:
                raise ValueError("semantic_nondeterminism")
            expected = set(spec["required"])
            for result in cold["methods"].values():
                selected = set(result["paths"]) - {"contract.md"}
                result["recall"] = len(expected & selected) / len(expected)
                result["distractors"] = len(selected - expected)
                result["false_hold"] = int(result["decision"] == "hold")
            rows[case] = {**cold, "warm_timings": warm["timings"], "peak_python_bytes": peak}
    try:
        distribution = version("sentence-transformers")
    except PackageNotFoundError:
        distribution = None
    return {"version": 1, "fixture_digest": _FIXTURE_DIGEST, "synthetic": rows,
            "model_qualification": "deferred_no_approved_encoder", "sentence_transformers": distribution,
            "persistent_bytes": 0, "provider_calls": 0}


if __name__ == "__main__":
    print(json.dumps(run_synthetic(), indent=2, sort_keys=True))
