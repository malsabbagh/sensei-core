import hashlib
import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch

from sensei_core.contracts import MAX_BYTES, negotiate, validate

ROOT = files("sensei_core.contracts")
GOLDEN = "3147fe9963a8bf4991f8b219b6523c2067cd4cc5f6865d2add417a12e0d65f1f"


def vector(name="success"):
    return ROOT.joinpath("vectors", name + ".json").read_bytes()


def fingerprint(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def encode(record):
    record.pop("identity", None)
    record["content_digest"] = fingerprint(record["payload"])
    record["identity"] = fingerprint(record)
    return json.dumps(record)


class Contracts(unittest.TestCase):
    def test_packaged_examples_and_schema(self):
        schema = json.loads(ROOT.joinpath("envelope-v1.schema.json").read_bytes())
        self.assertEqual(set(schema["required"]), set(json.loads(vector())))
        self.assertEqual(
            validate(vector()),
            {
                "status": "ok",
                "identity": GOLDEN,
                "enabled": ["envelope.v1"],
                "unavailable_optional": 1,
            },
        )
        self.assertEqual(
            validate(vector("refusal")),
            {
                "status": "unsupported",
                "reason": "required_feature",
            },
        )
        self.assertEqual(
            json.loads(vector("refusal")), json.loads(encode(json.loads(vector("refusal"))))
        )

    def test_independent_generator_and_file_cli(self):
        script = Path(__file__).resolve().parents[1] / "evaluation/contracts/vectors.py"
        generator = runpy.run_path(str(script))
        self.assertEqual(
            set(generator["STATUSES"].values()),
            {
                "ok",
                "unsupported",
                "missing_evidence",
                "policy_denied",
                "invalid",
            },
        )
        for case, expected in generator["STATUSES"].items():
            with self.subTest(case=case):
                raw = generator["generate"](case).encode()
                self.assertEqual(raw, vector(case))
                self.assertEqual(validate(raw)["status"], expected)
                path = ROOT.joinpath("vectors", case + ".json")
                result = subprocess.run(
                    [sys.executable, "-B", "-m", "sensei_core", "validate", str(path), "--json"],
                    check=False,
                    capture_output=True,
                    timeout=10,
                )
                self.assertEqual(result.returncode, int(expected != "ok"))
                self.assertEqual(json.loads(result.stdout), validate(raw))
                self.assertFalse(result.stderr)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires POSIX named pipes")
    def test_file_input_refuses_named_pipe_without_waiting(self):
        with tempfile.TemporaryDirectory() as tmp:
            pipe = Path(tmp) / "synthetic-canary"
            os.mkfifo(pipe)
            result = subprocess.run(
                [sys.executable, "-B", "-m", "sensei_core", "validate", str(pipe), "--json"],
                check=False,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(
                json.loads(result.stdout), {"status": "invalid", "reason": "unreadable"}
            )
            self.assertFalse(result.stderr)

    def test_reordering_and_identity(self):
        record = json.loads(vector())
        record["producer"] = dict(reversed(record["producer"].items()))
        reordered = json.dumps(dict(reversed(record.items())))
        self.assertEqual(validate(reordered)["identity"], GOLDEN)
        changed = set()
        for field in ("scope_digest", "item", "policy", "tree"):
            with self.subTest(field=field):
                record = json.loads(vector())
                if field == "item":
                    record["payload"]["items"][0]["digest"] = "a" * 64
                elif field == "tree":
                    record["repository"]["trees"][0]["oid"] = "b" * 40
                elif field == "policy":
                    record["policy"]["digest"] = "c" * 64
                else:
                    record[field] = "d" * 64
                self.assertEqual(validate(json.dumps(record))["reason"], "integrity")
                changed.add(validate(encode(record))["identity"])
        self.assertNotIn(GOLDEN, changed)
        self.assertEqual(len(changed), 4)

    def test_content_digest_checked_separately(self):
        record = json.loads(vector())
        del record["identity"]
        record["payload"]["items"][0]["id"] = "altered"
        record["identity"] = fingerprint(record)
        self.assertEqual(validate(json.dumps(record))["reason"], "integrity")

    def test_version_and_features(self):
        for major in (None, False, True, 0, "1", 1.0):
            self.assertEqual(negotiate(major, required=[])["status"], "invalid")
        self.assertEqual(negotiate(2, required=[])["status"], "unsupported")
        self.assertEqual(
            negotiate(1, required=[], optional=["preview.v2"]),
            {
                "status": "ok",
                "enabled": [],
                "unavailable_optional": 1,
            },
        )
        self.assertEqual(negotiate(1, required=["preview.v2"])["status"], "unsupported")
        self.assertEqual(validate(vector(), require=["preview.v2"])["status"], "unsupported")
        for required in ("envelope.v1", [1], ["x", "x"], [["x"]], None, ["x"] * 33):
            self.assertEqual(negotiate(1, required=required)["status"], "invalid")
        self.assertEqual(negotiate(1, required=["x"], optional=["x"])["status"], "invalid")
        record = json.loads(vector())
        record["version"]["major"] = 2
        self.assertEqual(validate(encode(record))["status"], "unsupported")
        del record["version"]["major"]
        self.assertEqual(validate(encode(record))["status"], "invalid")
        record["version"] = {"major": 1, "minor": 9}
        self.assertEqual(validate(encode(record))["status"], "ok")
        record["features"]["required"] = []
        self.assertEqual(validate(encode(record))["status"], "unsupported")

    def test_reader_requires_an_enabled_optional_capability(self):
        # Simulate a future reader without advertising preview support in Core.
        self.assertEqual(validate(vector(), require=["preview.v2"])["status"], "unsupported")
        with patch("sensei_core.contracts.SUPPORTED", frozenset({"envelope.v1", "preview.v2"})):
            self.assertEqual(validate(vector(), require=["preview.v2"])["status"], "ok")
            absent = json.loads(vector())
            absent["features"]["optional"] = []
            self.assertEqual(
                validate(encode(absent), require=["preview.v2"]),
                {"status": "unsupported", "reason": "missing_required_feature"},
            )

    def test_reader_preferences_do_not_hide_malformed_v1_records(self):
        malformed = json.loads(vector())
        del malformed["repository"]
        unordered = json.loads(vector())
        unordered["repository"]["trees"].reverse()
        for raw, reason in (
            (json.dumps(malformed), "shape"),
            (encode(unordered), "ordering"),
            (vector("tampered"), "integrity"),
        ):
            for require in ([], ["unknown.v2"], "bad"):
                with self.subTest(reason=reason, require=require):
                    self.assertEqual(
                        validate(raw, require=require), {"status": "invalid", "reason": reason}
                    )
        self.assertEqual(validate(vector(), require="bad")["status"], "invalid")
        self.assertEqual(validate('{"version":{"major":2}}')["status"], "unsupported")

    def test_untrusted_wire_data(self):
        exact = vector().ljust(MAX_BYTES, b" ")
        self.assertEqual(validate(exact)["status"], "ok")
        nested_duplicate = vector().replace(b'"major":', b'"major": 1, "major":')
        for raw in (
            nested_duplicate,
            exact + b" ",
            "é" * MAX_BYTES,
            b"\xff",
            b"[",
            b"[" * 20_000,
            vector().replace(b'"minor": 0', b'"minor": 0.0'),
            b"NaN",
            b"true",
            vector() + vector(),
            b"{}",
            {},
            None,
            "\ud800",
        ):
            self.assertEqual(validate(raw)["status"], "invalid")

    def test_closed_shapes_and_order(self):
        for change in (
            lambda r: r.update(extra="unexpected"),
            lambda r: r["producer"].update(extra="unexpected"),
            lambda r: r["version"].update(minor=True),
            lambda r: r["features"].update(optional=["z", "a"]),
            lambda r: r["features"].update(optional=["envelope.v1"]),
            lambda r: r["repository"]["trees"].reverse(),
            lambda r: r["repository"]["trees"][0].update(oid="HEAD"),
            lambda r: r["repository"]["trees"][1].update(role="base"),
            lambda r: r["payload"]["items"].append(r["payload"]["items"][0]),
            lambda r: r["policy"].update(decision="unknown"),
            lambda r: r.update(scope_digest="x" * 64),
        ):
            record = json.loads(vector())
            change(record)
            self.assertEqual(validate(encode(record))["status"], "invalid")

    def test_recomputed_hash_is_no_permission(self):
        for change, expected in (
            (lambda r: r["policy"].update(decision="deny"), "policy_denied"),
            (lambda r: r.update(redaction="blocked"), "policy_denied"),
            (lambda r: r.update(redaction="unchecked"), "missing_evidence"),
            (lambda r: r.update(coverage="partial"), "missing_evidence"),
            (lambda r: r.update(coverage="missing"), "missing_evidence"),
            (lambda r: r["payload"].update(items=[]), "missing_evidence"),
        ):
            record = json.loads(vector())
            change(record)
            self.assertEqual(validate(encode(record))["status"], expected)

    def test_cli_parity_and_safe_diagnostics(self):
        for raw, args, require in (
            (vector(), ["-"], []),
            (vector("refusal"), ["-"], []),
            (vector(), ["-", "--require", "synthetic-canary"], ["synthetic-canary"]),
            (b'{"synthetic-canary":421}', ["-"], []),
            (b" " * (MAX_BYTES + 1), ["-"], []),
            (b"", ["synthetic-canary-missing.json"], None),
        ):
            result = subprocess.run(
                [sys.executable, "-B", "-m", "sensei_core", "validate", "--json", *args],
                input=raw,
                check=False,
                capture_output=True,
                timeout=10,
            )
            expected = (
                validate(raw, require=require)
                if require is not None
                else {"status": "invalid", "reason": "unreadable"}
            )
            self.assertEqual(result.stderr, b"")
            self.assertNotIn(b"synthetic-canary", result.stdout)
            self.assertEqual(json.loads(result.stdout), expected)
            self.assertEqual(result.returncode, int(expected["status"] != "ok"))
