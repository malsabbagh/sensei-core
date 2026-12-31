"""Explicit creation of a private, empty state directory."""

import os
import stat
from pathlib import Path

_REPO_MARKERS = (".git", ".hg", ".svn")


class StateError(ValueError):
    """A safe refusal code, without the supplied path."""


def _exists(directory: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _check_location(directory: int) -> None:
    if any(_exists(directory, marker) for marker in _REPO_MARKERS) or (
        _exists(directory, "HEAD") and _exists(directory, "objects")
    ):
        raise StateError("repository_root")


def initialize(root: str, *, dry_run: bool = False) -> str:
    """Walk physical directories by descriptor. Create at most the last component."""
    if os.name != "posix":
        raise StateError("unsupported_platform")
    path = Path(root)
    if not path.is_absolute() or not path.name or ".." in path.parts or "\0" in root:
        raise StateError("invalid_root")
    if path.name.casefold() in _REPO_MARKERS:
        raise StateError("repository_root")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    try:
        directory = os.open(path.anchor, flags)
        try:
            for part in path.parts[1:-1]:
                _check_location(directory)
                child = os.open(part, flags, dir_fd=directory)
                os.close(directory)
                directory = child
            _check_location(directory)
            if _exists(directory, path.name):
                child = os.open(path.name, flags, dir_fd=directory)
                try:
                    info = os.fstat(child)
                    with os.scandir(child) as entries:
                        occupied = next(entries, None) is not None
                    if (
                        info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o700
                        or occupied
                    ):
                        raise StateError("conflicting_root")
                    return "unchanged"
                finally:
                    os.close(child)
            if dry_run:
                return "would_create"
            os.mkdir(path.name, mode=0o700, dir_fd=directory)
            return "created"
        finally:
            os.close(directory)
    except OSError:
        raise StateError("root_unavailable") from None
