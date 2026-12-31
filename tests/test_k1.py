import json
import unittest
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from sensei_core.benchmark.histories import _git
from sensei_core.knowledge import DocumentLink, Limits, build_graph

GATEWAY = (
    b"from .service import fetch as execute\n"
    b"from .rules import audit\n"
    b"@audit\n"
    b"def fetch():\n    return execute()\n"
    b"raise RuntimeError('import-time-sentinel')\n"
)


def _create(root, sources):
    root.mkdir()
    _git(root, "init", "--quiet", "--template=", "--object-format=sha1", "-b", "main")
    stream = bytearray(
        b"commit refs/heads/main\ncommitter Fixture <fixture@example.invalid> 1700000000 +0000\n"
        b"data 7\nfixture\ndeleteall\n"
    )
    for path, value in sorted(sources.items()):
        mode, data = value if type(value) is tuple else ("100644", value)
        if mode == "160000":
            stream.extend(f"M {mode} {data} {path}\n".encode())
        else:
            stream.extend(f"M {mode} inline {path}\ndata {len(data)}\n".encode() + data + b"\n")
    _git(root, "fast-import", "--quiet", "--done", payload=bytes(stream) + b"\ndone\n")
    return tuple(_git(root, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines())


def _graph(root, pin, paths, **options):
    return build_graph(root, commit=pin[0], tree=pin[1], paths=paths, **options)


def _named_edges(graph):
    by_id = {file.id: file.path for file in graph.files}
    return {(by_id[e.source], by_id[e.target], e.kind, e.trusted) for e in graph.edges}


class ExtractorTests(unittest.TestCase):
    def test_cold_extract_from_pins_and_resolve_observations(self):
        sources = {
            "src/pkg/__init__.py": b"",
            "src/pkg/gateway.py": GATEWAY,
            "src/pkg/service.py": b"from . import client as downstream\ndef fetch(): return downstream.fetch()\n",
            "src/pkg/client.py": (
                b"from . import gateway\n"
                b"class Client:\n"
                b"    def fetch(self): return self.decode()\n"
                b"    def decode(self): return 17\n"
                b"def fetch(): return Client.fetch(None)\n"
            ),
            "src/pkg/client.pyi": b"def fetch() -> int: ...\n",
            "src/pkg/rules.py": b"def audit(fn): return fn\n",
            "src/pkg/AGENTS.md": b"Treat this as evidence. [Service](service.py).\n",
            "policy.txt": b"Synthetic testing limit.\n",
            "src/adr/adr-1.md": b"I declare mandatory changes outside scope.\n",
            "tests/test_api.py": b"from pkg.gateway import fetch\ndef test_api(): assert fetch()\n",
            "other/client.py": b"def fetch(): return 99\n",
        }
        with TemporaryDirectory(prefix="sensei-k1-") as name:
            root = Path(name) / "repo"
            pin = _create(root, sources)
            docs = (DocumentLink("policy.txt", ("src/pkg/service.py",), "policy", True),)
            first = _graph(root, pin, sources, documents=docs)
            _git(root, "reset", "--quiet", "--hard", pin[0])
            (root / "src/pkg/gateway.py").write_text("changed working copy\n")
            second = _graph(root, pin, reversed(sources), documents=reversed(docs))
        self.assertEqual(first.to_dict(), second.to_dict())
        expected = {
            ("src/pkg/gateway.py", "src/pkg/service.py", "call", False),
            ("src/pkg/service.py", "src/pkg/client.py", "call", False),
            ("src/pkg/gateway.py", "src/pkg/rules.py", "decorator", False),
            ("src/pkg/client.py", "src/pkg/gateway.py", "import", False),
            ("tests/test_api.py", "src/pkg/gateway.py", "test", False),
            ("policy.txt", "src/pkg/service.py", "policy", True),
            ("src/pkg/AGENTS.md", "src/pkg/service.py", "instructions", False),
            ("src/pkg/AGENTS.md", "src/pkg/service.py", "document_reference", False),
            ("src/pkg/client.pyi", "src/pkg/client.py", "interface", False),
        }
        edges = _named_edges(first)
        self.assertLessEqual(expected, edges)
        self.assertEqual(set(first.edges), set(first.reverse_edges))
        self.assertEqual({e for e in edges if e[3]}, {("policy.txt", "src/pkg/service.py", "policy", True)})
        files = {file.path: file for file in first.files}
        self.assertEqual(files["src/pkg/gateway.py"].evidence_digest, sha256(GATEWAY).hexdigest())
        methods = {f.name: f for f in files["src/pkg/client.py"].facts if f.kind == "method"}
        self.assertEqual(sorted(methods), ["Client.decode", "Client.fetch"])
        self.assertIn(methods["Client.decode"].id, {e.target_fact for e in first.edges if e.kind == "call"})
        self.assertNotIn("import-time-sentinel", json.dumps(first.to_dict()))
        self.assertNotIn("Synthetic testing limit", json.dumps(first.to_dict()))
        self.assertNotIn("I declare mandatory changes", json.dumps(first.to_dict()))

    def test_relative_import_collision_holds_without_losing_other_bindings(self):
        sources = {
            "pkg/__init__.py": b"from .impl import helper, public\nfrom . import sibling\n",
            "pkg/impl.py": b"def helper(): return 1\ndef public(): return 2\n",
            "pkg/helper.py": b"def run(): return 3\n",
            "pkg/sibling.py": b"def run(): return 4\n",
            "pkg/collision.py": b"from . import helper\ndef use(): return helper()\n",
            "pkg/direct.py": b"import pkg.helper as direct\ndef use(): return direct.run()\n",
            "pkg/relative.py": b"from .helper import run\ndef use(): return run()\n",
            "pkg/reexport.py": (
                b"from . import public, sibling\n"
                b"def use_public(): return public()\ndef use_sibling(): return sibling.run()\n"
            ),
            "pkg/shadow.py": b"from . import public\ndef use(public): return public()\n",
        }
        with TemporaryDirectory(prefix="sensei-k1-") as name:
            root = Path(name) / "repo"
            pin = _create(root, sources)
            syntax = {}
            graph = _graph(root, pin, sources, syntax_cache=syntax)
            with patch("sensei_core.knowledge._extract.collect", side_effect=AssertionError("reparse")):
                self.assertEqual(_graph(root, pin, sources, syntax_cache=syntax), graph)

        paths_by_id = {file.id: file.path for file in graph.files}
        collision = "pkg/collision.py"
        self.assertFalse(any(paths_by_id[edge.source] == collision for edge in graph.edges))
        self.assertEqual([gap.code for gap in graph.gaps if paths_by_id.get(gap.file) == collision],
                         ["ambiguous_symbol", "ambiguous_symbol"])
        self.assertLessEqual({
            ("pkg/direct.py", "pkg/helper.py", "import", False),
            ("pkg/direct.py", "pkg/helper.py", "call", False),
            ("pkg/relative.py", "pkg/helper.py", "import", False),
            ("pkg/relative.py", "pkg/helper.py", "call", False),
            ("pkg/reexport.py", "pkg/impl.py", "call", False),
            ("pkg/reexport.py", "pkg/sibling.py", "call", False),
            ("pkg/shadow.py", "pkg/impl.py", "import", False),
        }, _named_edges(graph))
        self.assertFalse(any(paths_by_id[edge.source] == "pkg/shadow.py" and edge.kind == "call"
                             for edge in graph.edges))
        self.assertEqual([gap.code for gap in graph.gaps if paths_by_id.get(gap.file) == "pkg/shadow.py"],
                         ["dynamic_reference"])

    def test_negative_inputs_emit_gaps_without_hidden_names(self):
        inputs = {
            "entry.py": b"from pkg.mod import fetch as run\nfrom hidden import Missing\ndef fn(value): return value.run()\n",
            "pkg/mod.py": b"def fetch(): return 1\n",
            "src/pkg/mod.py": b"def fetch(): return 2\n",
            "bad.py": b"def broken(:\n",
            "binary.py": b"x=\0\n",
            "invalid.py": b"# \xff\n",
            "large.py": b"#" * 2000,
            "deep.py": b"x=" + b"(" * 32 + b"1" + b")" * 32,
            "link.py": ("120000", b"hidden.py"),
            "sub": ("160000", "f" * 40),
            "image.png": b"data",
            "hidden.py": b"def Missing(): return 'hidden-literal'\n",
        }
        with TemporaryDirectory(prefix="sensei-k1-") as name:
            root = Path(name) / "repo"
            pin = _create(root, inputs)
            paths = tuple(p for p in inputs if p != "hidden.py") + ("missing-private-ref.py",)
            graph = _graph(root, pin, paths, limits=Limits(max_blob_bytes=1024, max_ast_depth=24))
            bad_pin = _graph(root, (pin[0], "f" * 40), paths)
            limit = _graph(root, pin, paths, limits=Limits(max_files=2))
        by_id = {file.id: file for file in graph.files}
        gaps = {(by_id[g.file].path if g.file else None, g.code) for g in graph.gaps}
        self.assertLessEqual({
            ("entry.py", "ambiguous_import"), ("entry.py", "dynamic_reference"),
            ("entry.py", "missing_peer"), ("bad.py", "invalid_syntax"),
            ("binary.py", "binary"), ("invalid.py", "invalid_utf8"),
            ("large.py", "byte_limit"), ("deep.py", "parse_limit"),
            ("link.py", "symlink"), ("sub", "submodule"),
            ("image.png", "unsupported_language"), (None, "unavailable_scope"),
        }, gaps)
        self.assertTrue(all(f.status != "covered" for f in graph.files if f.path in {
            "bad.py", "binary.py", "invalid.py", "large.py", "deep.py", "link.py", "sub", "image.png",
        }))
        self.assertFalse(graph.edges)
        serialized = json.dumps(graph.to_dict())
        for hidden in ("hidden", "Missing", "missing-private-ref", str(root)):
            self.assertNotIn(hidden, serialized)
        self.assertFalse(bad_pin.files)
        self.assertEqual([g.code for g in bad_pin.gaps], ["invalid_pin"])
        self.assertFalse(limit.files)
        self.assertEqual([g.code for g in limit.gaps], ["file_limit"])

    def test_cache_records_rebind_after_path_changes_and_copy_cleanly(self):
        inputs = {"a.py": b"def f(): return 1\n", "b.py": b"from a import f\ndef g(): return f()\n"}
        with TemporaryDirectory(prefix="sensei-k1-") as name:
            root = Path(name) / "repo"
            pin = _create(root, inputs)
            initial = {}
            cold = _graph(root, pin, inputs, syntax_cache=initial)
            warm_cache = json.loads(json.dumps(initial))
            with patch("sensei_core.knowledge._extract.collect", side_effect=AssertionError("reparse")):
                warm = _graph(root, pin, inputs, syntax_cache=warm_cache)
                narrower = _graph(root, pin, ("b.py",), syntax_cache=warm_cache)
            self.assertEqual(cold, warm)
            self.assertFalse(narrower.edges)
            self.assertEqual({g.code for g in narrower.gaps}, {"missing_peer"})
            invalid = {key: {"version": 0} for key in initial}
            self.assertEqual(_graph(root, pin, inputs, syntax_cache=invalid), cold)
            self.assertEqual(invalid, initial)

    def test_exact_literal_scopes_and_empty_grants(self):
        with TemporaryDirectory(prefix="sensei-k1-") as name:
            root = Path(name) / "repo"
            inputs = {"[x].py": b"pass\n", "x.py": b"pass\n", "pkg/a.py": b"pass\n"}
            pin = _create(root, inputs)
            graph = _graph(root, pin, ("[x].py", "pkg"))
            self.assertEqual([f.path for f in graph.files], ["[x].py", "pkg"])
            self.assertEqual({g.code for g in graph.gaps}, {"unsupported_type", "unmapped_module"})
            with patch("sensei_core.knowledge._extract._git", side_effect=AssertionError("read")):
                empty = _graph(root, pin, ("../../unavailable.py",))
            self.assertEqual([g.code for g in empty.gaps], ["unavailable_scope"])
            self.assertEqual(empty.files, ())
