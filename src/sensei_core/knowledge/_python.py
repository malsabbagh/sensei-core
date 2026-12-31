"""Collect bounded syntax and resolve static references within selected modules."""

from __future__ import annotations

import ast
import io
import tokenize
import warnings
from collections import defaultdict
from dataclasses import dataclass, field

from ._records import Fact, Span, digest


class ParseGap(ValueError):
    """Fixed syntax coverage code."""


def make_fact(blob, kind, name, span):
    return Fact(digest((blob, kind, name, tuple(vars(span).values()))), kind, name, span)


def _span(node):
    return Span(node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)


def _parse(source, limits):
    # Reject deep expressions and blocks before invoking the Python compiler parser.
    nesting = indent = tokens = 0
    try:
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            tokens += 1
            if token.type == tokenize.OP:
                if token.string in ("(", "[", "{"):
                    nesting += 1
                if token.string in (")", "]", "}"):
                    nesting -= 1
            if token.type == tokenize.INDENT:
                indent += 1
            if token.type == tokenize.DEDENT:
                indent -= 1
            if nesting + indent > limits.max_ast_depth or tokens > limits.max_ast_nodes:
                raise ParseGap("parse_limit")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            warnings.simplefilter("ignore", DeprecationWarning)
            tree = ast.parse(source)
    except (SyntaxError, tokenize.TokenError):
        raise ParseGap("invalid_syntax") from None
    except (RecursionError, OverflowError, MemoryError):
        raise ParseGap("parse_limit") from None
    # The parser can also produce deep trees without bracket nesting.
    stack = [(tree, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > limits.max_ast_nodes or depth > limits.max_ast_depth:
            raise ParseGap("parse_limit")
        stack.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
    return tree


@dataclass
class _Binding:
    fact: Fact | None = None
    reference: str = ""
    local_scope: _Scope | None = None


@dataclass
class _Scope:
    parent: _Scope | None = None
    qualname: str = ""
    kind: str = "module"
    bindings: dict = field(default_factory=lambda: defaultdict(list))
    wildcard: bool = False
    receiver: str = ""
    member_of: _Scope | None = None


@dataclass(frozen=True)
class Reference:
    fact: Fact
    scope: _Scope
    owner: Fact | None
    chain: tuple[str, ...] = ()
    import_target: str = ""


def _chain(node):
    suffix = []
    while isinstance(node, ast.Attribute):
        suffix.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return (node.id, *reversed(suffix))
    return ()


_BRANCHES = (
    ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.TryStar, ast.Match, ast.With,
    ast.AsyncWith, ast.IfExp, ast.BoolOp,
)
_PACKAGE_FILES = {"__init__.py", "__init__.pyi"}


class _Collector(ast.NodeVisitor):
    def __init__(self, blob, is_test):
        self.blob = blob
        self.is_test = is_test
        self.scope = self.root = _Scope()
        self.owner = None
        self.conditional = False
        self.facts = []
        self.references = []

    def _fact(self, kind, name, node):
        fact = make_fact(self.blob, kind, name, _span(node))
        self.facts.append(fact)
        return fact

    def _bind(self, name, binding=None):
        self.scope.bindings[name].append(binding if binding and not self.conditional else _Binding())

    def generic_visit(self, node):
        old = self.conditional
        self.conditional = old or isinstance(node, _BRANCHES)
        super().generic_visit(node)
        self.conditional = old

    def _definition(self, node, kind):
        qualified = ".".join(filter(None, (self.scope.qualname, node.name)))
        if kind == "function" and self.is_test and node.name.startswith("test_"):
            fact_kind = "test"
        elif kind == "function" and self.scope.kind == "class":
            fact_kind = "method"
        else:
            fact_kind = kind
        fact = self._fact(fact_kind, qualified, node)
        outer = self.scope
        parent = outer.parent if outer.kind == "class" else outer
        inner = _Scope(parent, qualified, kind)
        self._bind(node.name, _Binding(fact=fact, local_scope=inner))
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call):
                self._reference(decorator, _chain(decorator), "decorator")
            self.visit(decorator)
        if kind == "class":
            annotations = [*node.bases, *node.keywords]
        else:
            annotations = [*node.args.defaults, *(d for d in node.args.kw_defaults if d)]
            args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
            if node.args.vararg:
                args.append(node.args.vararg)
            if node.args.kwarg:
                args.append(node.args.kwarg)
            for arg in args:
                inner.bindings[arg.arg].append(_Binding())
                if arg.annotation:
                    annotations.append(arg.annotation)
            if node.returns:
                annotations.append(node.returns)
            if outer.kind == "class" and args and not any(
                _chain(d) == ("staticmethod",) for d in node.decorator_list
            ):
                inner.receiver = args[0].arg
                inner.member_of = outer
        for expression in annotations:
            self.visit(expression)
        old = self.scope, self.owner, self.conditional
        self.scope, self.owner, self.conditional = inner, fact, False
        for child in node.body:
            self.visit(child)
        self.scope, self.owner, self.conditional = old

    def visit_ClassDef(self, node):
        self._definition(node, "class")

    def visit_FunctionDef(self, node):
        self._definition(node, "function")

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Import(self, node):
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            prefix = alias.name if alias.asname else local
            self._import(alias, local, alias.name, prefix)

    def visit_ImportFrom(self, node):
        prefix = "." * node.level + (node.module or "")
        separator = "." if node.module else ""
        for alias in node.names:
            local = alias.asname or alias.name
            target = f"{prefix}{separator}{alias.name}"
            self._import(alias, local, target, target)

    def _import(self, alias, local, target, binding):
        fact = self._fact("import", alias.asname or "", alias)
        if local == "*":
            self.scope.wildcard = True
        else:
            self._bind(local, _Binding(reference=binding))
        self.references.append(
            Reference(fact, self.scope, self.owner, import_target=target)
        )

    def _reference(self, node, chain, kind):
        # Record the anchor only. Raw unresolved targets can reference denied paths.
        fact = self._fact(kind, "", node)
        self.references.append(Reference(fact, self.scope, self.owner, chain))

    def visit_Call(self, node):
        self._reference(node, _chain(node.func), "call")
        self.generic_visit(node)

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Del, ast.Store)):
            self._bind(node.id)

    def visit_ExceptHandler(self, node):
        if node.name:
            self._bind(node.name)
        self.generic_visit(node)

    def visit_MatchAs(self, node):
        if node.name:
            self._bind(node.name)
        self.generic_visit(node)

    visit_MatchStar = visit_MatchAs

    def visit_MatchMapping(self, node):
        if node.rest:
            self._bind(node.rest)
        self.generic_visit(node)

    def visit_Global(self, node):
        for name in node.names:
            self._bind(name)

    visit_Nonlocal = visit_Global

    def visit_Lambda(self, node):
        self._dynamic_body(node)

    def _dynamic_body(self, node):
        # A separate dynamic scope avoids assigning lambda/comprehension names to
        # the enclosing function or resolving calls through shadowed bindings.
        old_scope = self.scope
        self.scope = _Scope(wildcard=True)
        self.generic_visit(node)
        self.scope = old_scope

    visit_ListComp = _dynamic_body
    visit_SetComp = _dynamic_body
    visit_GeneratorExp = _dynamic_body
    visit_DictComp = _dynamic_body


@dataclass
class Syntax:
    root: _Scope
    facts: tuple[Fact, ...]
    references: tuple[Reference, ...]


def collect(source, blob, is_test, limits):
    collector = _Collector(blob, is_test)
    collector.visit(_parse(source, limits))
    facts = tuple(sorted(set(collector.facts), key=lambda fact: (fact.span, fact.kind, fact.id)))
    return Syntax(collector.root, facts, tuple(collector.references))


class Resolver:
    def __init__(self, modules, syntax):
        self.modules = modules
        self.syntax = syntax

    @staticmethod
    def _absolute(raw, current, is_package):
        level = len(raw) - len(raw.lstrip("."))
        if level == 0:
            return raw
        if current is None:
            return ""
        package = current.split(".") if is_package else current.split(".")[:-1]
        if level > len(package):
            return ""
        return ".".join(filter(None, (*package[:len(package) + 1 - level], raw[level:])))

    def _relative_import_conflict(self, target):
        owner, _, name = target.rpartition(".")
        matches = self.modules.get(owner, ())
        if len(matches) > 1:
            return "ambiguous_import"
        if not matches or (parsed := self.syntax.get(matches[0])) is None:
            return ""
        scope = parsed.root
        bindings = scope.bindings.get(name, ())
        is_package = matches[0].rsplit("/", 1)[-1] in _PACKAGE_FILES
        # An explicit re-export of the same submodule is one target. A different
        # binding or a wildcard leaves the owner of the imported name uncertain.
        if scope.wildcard or len(bindings) > 1 or (
            bindings and self._absolute(bindings[0].reference, owner, is_package) != target
        ):
            return "ambiguous_symbol"
        return ""

    def _module_reference(self, raw, path, current, tail=(), depth=0):
        if depth >= 12:
            return None, None, "resolution_limit"
        target = self._absolute(raw, current, path.rsplit("/", 1)[-1] in _PACKAGE_FILES)
        if not target:
            return None, None, "missing_peer"
        if raw.startswith(".") and self.modules.get(target) and (conflict := self._relative_import_conflict(target)):
            return None, None, conflict
        parts = (*target.split("."), *tail)
        for index in range(len(parts), 0, -1):
            module = ".".join(parts[:index])
            matches = self.modules.get(module, ())
            if len(matches) > 1:
                return None, None, "ambiguous_import"
            if matches:
                peer = matches[0]
                if peer not in self.syntax:
                    return None, None, "missing_peer"
                remainder = parts[index:]
                if not remainder:
                    return peer, None, ""
                scope = self.syntax[peer].root
                return self._binding(peer, module, scope, remainder, depth + 1)
        return None, None, "missing_peer"

    def _binding(self, path, module, scope, chain, depth=0):
        # Local descent consumes a component without spending an import hop.
        for position, name in enumerate(chain):
            if scope.wildcard:
                return None, None, "dynamic_reference"
            bindings = scope.bindings.get(name)
            if bindings is None:
                return None, None, "missing_peer"
            if len(bindings) != 1:
                return None, None, "ambiguous_symbol"
            binding = bindings[0]
            if binding.reference:
                return self._module_reference(binding.reference, path, module, chain[position + 1:], depth)
            if not binding.fact:
                return None, None, "dynamic_reference"
            if position + 1 == len(chain):
                return path, binding.fact, ""
            scope = binding.local_scope
            if scope is None or scope.kind != "class":
                break
        return None, None, "dynamic_reference"

    def resolve(self, path, module, reference):
        if reference.import_target:
            if reference.import_target.endswith("*"):
                return None, None, "dynamic_reference"
            return self._module_reference(reference.import_target, path, module)
        if not reference.chain:
            return None, None, "dynamic_reference"
        scope = reference.scope
        name, *tail = reference.chain
        if (
            tail and scope.member_of is not None and name == scope.receiver
            and len(scope.bindings[name]) == 1
        ):
            return self._binding(path, module, scope.member_of, tail)
        while scope is not None:
            if scope.wildcard or name in scope.bindings:
                return self._binding(path, module, scope, reference.chain)
            scope = scope.parent
        return None, None, "dynamic_reference"


def dump_syntax(syntax):
    """Private JSON-compatible IR. Store only in a screened, partitioned cache."""
    scopes = [syntax.root]
    indexes = {id(syntax.root): 0}

    def index(scope):
        if scope is None:
            return None
        if id(scope) not in indexes:
            indexes[id(scope)] = len(scopes)
            scopes.append(scope)
        return indexes[id(scope)]

    references = [
        [r.fact.id, index(r.scope), r.owner.id if r.owner else "", list(r.chain), r.import_target]
        for r in syntax.references
    ]
    rows = []
    for scope in scopes:
        rows.append([
            index(scope.parent), scope.qualname, scope.kind, scope.wildcard, scope.receiver,
            index(scope.member_of),
            {
                key: [[b.fact.id if b.fact else "", b.reference, index(b.local_scope)] for b in values]
                for key, values in sorted(scope.bindings.items())
            },
        ])
    return {
        "version": 1,
        "facts": [[f.kind, f.name, list(vars(f.span).values())] for f in syntax.facts],
        "scopes": rows,
        "references": references,
    }


def load_syntax(value, blob, limits):
    """Reconstruct a versioned cache record, or reparse on invalid cache shape."""
    try:
        if type(value) is not dict or value.get("version") != 1:
            return None
        raw_facts, raw_refs, raw_scopes = (value[key] for key in ("facts", "references", "scopes"))
        maximum = limits.max_ast_nodes
        if any(type(rows) is not list or len(rows) > maximum for rows in (raw_facts, raw_refs, raw_scopes)):
            return None
        facts = []
        for kind, name, coords in raw_facts:
            if kind not in {"class", "function", "method", "test", "import", "call", "decorator"}:
                return None
            if type(name) is not str or type(coords) is not list or len(coords) != 4:
                return None
            if any(type(coordinate) is not int or coordinate < 0 for coordinate in coords):
                return None
            facts.append(make_fact(blob, kind, name, Span(*coords)))
        by_id = {fact.id: fact for fact in facts}
        by_id[""] = None
        scopes = [_Scope() for _ in raw_scopes]

        def scope(index):
            if index is None:
                return None
            if type(index) is not int or not 0 <= index < len(scopes):
                raise ValueError
            return scopes[index]

        bindings_count = 0
        for target, (parent, name, kind, wildcard, receiver, member, bindings) in zip(scopes, raw_scopes):
            if (
                type(name) is not str or type(receiver) is not str or type(wildcard) is not bool
                or kind not in {"module", "class", "function"} or type(bindings) is not dict
            ):
                return None
            target.parent = scope(parent)
            target.qualname, target.kind, target.wildcard = name, kind, wildcard
            target.receiver, target.member_of = receiver, scope(member)
            for key, records in bindings.items():
                if type(records) is not list or type(key) is not str:
                    return None
                bindings_count += len(records)
                if bindings_count > maximum:
                    return None
                for fact_id, reference, local in records:
                    if type(reference) is not str:
                        return None
                    local_scope = scope(local)
                    if local_scope is not None:
                        # A definition advances its owner's qualified name. Lexical
                        # parents and method receivers can legitimately point back.
                        qualified = f"{name}.{key}" if name else key
                        if not key.isidentifier() or raw_scopes[local][1] != qualified:
                            return None
                    target.bindings[key].append(_Binding(by_id[fact_id], reference, local_scope))
        # A bad cache must never introduce a cycle into lexical lookup.
        for current in scopes:
            for _ in range(limits.max_ast_depth + 1):
                if current is None:
                    break
                current = current.parent
            else:
                return None
        references = []
        for fact_id, scope_id, owner, chain, target in raw_refs:
            if (
                not fact_id or scope_id is None or type(chain) is not list or len(chain) > limits.max_ast_depth
                or any(type(name) is not str for name in chain) or type(target) is not str
            ):
                return None
            references.append(Reference(by_id[fact_id], scope(scope_id), by_id[owner], tuple(chain), target))
        return Syntax(scopes[0], tuple(facts), tuple(references))
    except (IndexError, KeyError, ValueError, TypeError):
        return None
