import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sensei_core import __version__
from sensei_core.cli import main
from sensei_core.state import StateError, initialize


class Bootstrap(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.parent = Path(tmp.name).resolve()
        self.root = self.parent / "private-canary"

    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(args))
            except SystemExit as exit_:
                code = exit_.code
        self.assertNotIn("private-canary", out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def test_read_only_commands(self):
        with contextlib.chdir(self.parent), patch.dict(os.environ, {}, clear=True):
            self.assertIn(__version__, self.invoke("--version")[1])
            self.assertIn("--help", self.invoke("--help")[1])
            self.assertTrue(json.loads(self.invoke("doctor", "--json")[1])["offline"])
            self.assertEqual(self.invoke("private-canary")[0], 2)
            self.assertEqual(self.invoke("init")[0], 2)
            self.assertEqual(list(self.parent.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "requires directory descriptors")
    def test_dry_run_repeat_and_preservation(self):
        args = ("init", "--root", str(self.root))
        self.assertEqual(self.invoke(*args, "--dry-run"), (0, "would_create\n", ""))
        self.assertFalse(self.root.exists())
        self.assertEqual(self.invoke(*args)[1], "created\n")
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.invoke(*args)[1], "unchanged\n")
        settings = self.root / "settings.json"
        settings.write_bytes(b"synthetic")
        self.assertEqual(self.invoke(*args)[0], 1)
        self.assertEqual(settings.read_bytes(), b"synthetic")
        self.assertEqual(list(self.root.iterdir()), [settings])

    @unittest.skipUnless(os.name == "posix", "requires directory descriptors")
    def test_reject_conflicts(self):
        repo = self.parent / "repo"
        repo.mkdir()
        (repo / ".git").touch()
        (repo / "nested").mkdir()
        link = self.parent / "link"
        link.symlink_to(self.parent)
        file = self.parent / "file"
        file.touch()
        public = self.parent / "public"
        public.mkdir()
        public.chmod(0o755)
        for root in [
            repo / "nested" / "new",
            link,
            link / "new",
            file,
            public,
            self.root / "missing",
            "",
            "../private-canary",
            "/",
        ]:
            with self.subTest(root=Path(root).name), self.assertRaises(StateError):
                initialize(str(root))
        self.assertFalse((self.parent / "new").exists())
        self.assertFalse((repo / "nested" / "new").exists())

    def test_single_explicit_destination(self):
        other = self.parent / "other"
        code, _, _ = self.invoke("init", "--root", str(self.root), "--root", str(other))
        self.assertEqual(code, 2)
        self.assertEqual(list(self.parent.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "requires directory descriptors")
    def test_repository_markers_and_bare_repositories(self):
        for name in (".git", ".hg", ".svn", ".Git"):
            with self.assertRaisesRegex(StateError, "repository_root"):
                initialize(str(self.parent / name))
        self.assertEqual(list(self.parent.iterdir()), [])
        (self.parent / "objects").mkdir()
        (self.parent / "HEAD").touch()
        for dry in (True, False):
            with self.assertRaisesRegex(StateError, "repository_root"):
                initialize(str(self.root), dry_run=dry)
        self.assertFalse(self.root.exists())

    def test_permission_failure(self):
        with patch("sensei_core.state.os.mkdir", side_effect=PermissionError("private-canary")):
            self.assertEqual(self.invoke("init", "--root", str(self.root))[0], 1)
        self.assertFalse(self.root.exists())
