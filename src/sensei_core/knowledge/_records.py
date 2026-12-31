"""Deterministic local records for pinned source observations."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from hashlib import sha256

EXTRACTOR_VERSION = 1
# Version 1 could attribute package re-exports to a same-named sibling.
RESOLUTION_VERSION = 2


def digest(value):
    encoded = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()
    return sha256(encoded).hexdigest()


@dataclass(frozen=True)
class Limits:
    max_files: int = 256
    max_blob_bytes: int = 128 * 1024
    max_total_bytes: int = 4 * 1024 * 1024
    max_ast_nodes: int = 12_000
    max_ast_depth: int = 80
    max_graph_edges: int = 24_000
    max_facts: int = 24_000


@dataclass(frozen=True)
class DocumentLink:
    path: str
    applies_to: tuple[str, ...]
    kind: str = "contract"
    trusted: bool = False


@dataclass(frozen=True, order=True)
class Span:
    line: int
    column: int
    end_line: int
    end_column: int


@dataclass(frozen=True, order=True)
class Fact:
    id: str
    kind: str
    name: str
    span: Span


@dataclass(frozen=True)
class File:
    id: str
    path: str
    blob: str
    kind: str
    status: str
    module: str | None
    size: int | None
    evidence_digest: str | None
    facts: tuple[Fact, ...] = ()


@dataclass(frozen=True, order=True)
class Edge:
    source: str
    target: str
    kind: str
    span: Span
    source_fact: str = ""
    target_fact: str = ""
    trusted: bool = False


@dataclass(frozen=True, order=True)
class Gap:
    code: str
    file: str = ""
    fact: str = ""


@dataclass(frozen=True)
class Snapshot:
    commit: str
    tree: str
    scope_digest: str
    module_roots: tuple[str, ...]
    runtime_grammar: str
    extractor_version: int
    resolution_version: int
    limits: Limits


@dataclass(frozen=True)
class Graph:
    identity: str
    snapshot: Snapshot
    files: tuple[File, ...]
    edges: tuple[Edge, ...]
    reverse_edges: tuple[Edge, ...]
    gaps: tuple[Gap, ...]

    def to_dict(self) -> dict:
        """Return the canonical local record, with provenance and coverage."""
        return json.loads(json.dumps(asdict(self), sort_keys=True))
