"""Bounded, disposable storage. All operations stay inside a private directory."""

from __future__ import annotations

import json
import os
import re
import stat
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from itertools import islice
from pathlib import Path
from time import time

from ..state import StateError, _check_location, _exists

if os.name == "posix":
    import fcntl


_DIRECTORY = "sensei-core-index-v1"
_KEY = re.compile(r"[a-f0-9]{64}")
_MAX_PARTITIONS = 32
_MAX_BYTES = 8 * 1024 * 1024
_LIFETIME = 30 * 24 * 60 * 60
_ENTRY = "index.json"
_PENDING = "pending"


class CacheMiss(ValueError):
    """Cache availability codes safe to report locally."""


def _canonical(value):
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False,
    ).encode("ascii")


def _private(info, mode):
    return info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == mode


@contextmanager
def _dir(parent, name, *, create=False, private=False):
    if create:
        try:
            os.mkdir(name, mode=0o700, dir_fd=parent)
        except FileExistsError:
            pass
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(name, flags, dir_fd=parent)
    try:
        if private and not _private(os.fstat(fd), 0o700):
            raise CacheMiss("unsafe_cache")
        yield fd
    finally:
        os.close(fd)


def _lock(fd, *, exclusive):
    try:
        mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        fcntl.flock(fd, mode | fcntl.LOCK_NB)
    except BlockingIOError:
        raise CacheMiss("cache_busy") from None


def cache_parent(parent, run_root):
    if parent is None:
        if run_root is not None:
            raise CacheMiss("workspace_cache_opt_in_required")
        parent = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    root = Path(parent)
    if root.anchor != "/" or ".." in root.parts or "\0" in str(root):
        raise CacheMiss("unsafe_cache")
    return root / _DIRECTORY


def _directory_id(info):
    return info.st_dev, info.st_ino


def _workspace_ids(root, run_root):
    if run_root is None:
        return ()
    try:
        run = Path(run_root).resolve(strict=True)
        if not (root.is_relative_to(run) or run.is_relative_to(root)):
            return tuple(_directory_id(path.stat()) for path in (run, *run.parents))
    except (OSError, RuntimeError, ValueError):
        raise CacheMiss("unsafe_cache") from None
    raise CacheMiss("unsafe_cache")


def _check_ancestor(fd):
    _check_location(fd)
    if _exists(fd, "workspace.v1.json"):
        raise CacheMiss("unsafe_cache")


@contextmanager
def root_fd(root, *, create=False, run_root=None):
    if os.name != "posix":
        raise CacheMiss("cache_unsupported")
    workspace_ids = _workspace_ids(root, run_root)
    # Descriptor traversal rejects symlinks and checkout ancestors. Only the
    # cache directory and its immediate parent may be created.
    try:
        with _dir(None, "/") as anchor:
            fd = anchor
            with ExitStack() as stack:
                for index, part in enumerate(root.parts[1:]):
                    _check_ancestor(fd)
                    # Distinct path spellings can identify the same workspace.
                    if workspace_ids and _directory_id(os.fstat(fd)) == workspace_ids[0]:
                        raise CacheMiss("unsafe_cache")
                    leaf = index == len(root.parts) - 2
                    fd = stack.enter_context(
                        _dir(fd, part, create=create and index >= len(root.parts) - 3,
                             private=leaf)
                    )
                _check_ancestor(fd)
                # An existing cache root must also stay outside the workspace's ancestors.
                if workspace_ids and _directory_id(os.fstat(fd)) in workspace_ids:
                    raise CacheMiss("unsafe_cache")
                yield fd
    except FileNotFoundError:
        raise CacheMiss("cache_absent") from None
    except (StateError, OSError):
        raise CacheMiss("cache_unavailable") from None


def _partition_names(root):
    with os.scandir(root) as entries:
        # Treat a directory full of foreign entries as unavailable. Never
        # traverse an unbounded directory that an operator supplied by mistake.
        names = [entry.name for entry in islice(entries, _MAX_PARTITIONS + 1)]
    if len(names) > _MAX_PARTITIONS:
        raise CacheMiss("cache_capacity")
    return sorted(names)


@contextmanager
def partition(root, key, *, write=False, run_root=None):
    if not _KEY.fullmatch(key):
        raise CacheMiss("unsafe_cache")
    with root_fd(root, create=write, run_root=run_root) as fd:
        _lock(fd, exclusive=False)
        try:
            os.stat(key, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            if not write:
                raise
            fcntl.flock(fd, fcntl.LOCK_UN)
            _lock(fd, exclusive=True)
            names = _partition_names(fd)
            if key not in names:
                if len(names) == _MAX_PARTITIONS:
                    raise CacheMiss("cache_capacity")
                with _dir(fd, key, create=True, private=True):
                    pass
            fcntl.flock(fd, fcntl.LOCK_UN)
            _lock(fd, exclusive=False)
        with _dir(fd, key, private=True) as part:
            _lock(part, exclusive=write)
            yield part


def _entry_info(fd, name):
    try:
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not _private(info, 0o600):
        raise CacheMiss("unsafe_cache")
    return info


def _read_entry(fd):
    if _entry_info(fd, _ENTRY) is None:
        raise CacheMiss("cache_absent")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(_ENTRY, flags, dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not _private(info, 0o600):
            raise CacheMiss("unsafe_cache")
        if info.st_size > _MAX_BYTES:
            raise CacheMiss("cache_corrupt")
        content = stream.read(_MAX_BYTES + 1)
    if len(content) != info.st_size:
        raise CacheMiss("cache_corrupt")
    return content, info


def read(fd, *, schema, key, now=None):
    content, info = _read_entry(fd)
    if (time() if now is None else now) - info.st_mtime >= _LIFETIME:
        raise CacheMiss("cache_expired")
    check, _, payload = content.partition(b"\n")
    if check != sha256(payload).hexdigest().encode("ascii"):
        raise CacheMiss("cache_corrupt")
    try:
        value = json.loads(payload)
        if (
            type(value) is not dict or set(value) != {"schema", "partition", "records"}
            or _canonical(value) != payload or value["partition"] != key
        ):
            raise ValueError
    except (ValueError, RecursionError, UnicodeError):
        raise CacheMiss("cache_corrupt") from None
    if value["schema"] != schema:
        raise CacheMiss("cache_schema_changed")
    return value["records"], info.st_size, int(info.st_mtime)


def publish(fd, key, schema, records, *, screen):
    """Screen by caller-supplied sink contract before creating a staging file."""
    value = {"schema": schema, "partition": key, "records": records}
    payload = _canonical(value)
    content = sha256(payload).hexdigest().encode("ascii") + b"\n" + payload
    if len(content) > _MAX_BYTES:
        raise CacheMiss("cache_capacity")
    screen(records)
    _entry_info(fd, _ENTRY)
    if _entry_info(fd, _PENDING) is not None:
        os.unlink(_PENDING, dir_fd=fd)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    staged = os.open(_PENDING, flags, 0o600, dir_fd=fd)
    try:
        with os.fdopen(staged, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(_PENDING, _ENTRY, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
    finally:
        try:
            os.unlink(_PENDING, dir_fd=fd)
        except FileNotFoundError:
            pass
    return len(content)


def _candidates(part, now, remove_all):
    entry = _entry_info(part, _ENTRY)
    staged = _entry_info(part, _PENDING)
    with os.scandir(part) as entries:
        if any(item.name not in {_ENTRY, _PENDING} for item in entries):
            return None
    expired = entry and (entry.st_size > _MAX_BYTES or now - entry.st_mtime >= _LIFETIME)
    if remove_all or expired or entry is None:
        return [name for name, info in ((_ENTRY, entry), (_PENDING, staged)) if info is not None]
    return [_PENDING] if staged else None


def prune(root, *, apply=False, remove_all=False, run_root=None):
    """Return aggregate counts. This operation never opens cached records."""
    entries = removed_bytes = 0
    status = "pruned" if apply else "preview"
    try:
        with root_fd(root, run_root=run_root) as fd:
            # A running partition reader/writer holds a shared root lock.
            _lock(fd, exclusive=True)
            now = time()
            for name in filter(_KEY.fullmatch, _partition_names(fd)):
                try:
                    with _dir(fd, name, private=True) as part:
                        candidates = _candidates(part, now, remove_all)
                        if candidates is None:
                            continue
                        for filename in candidates:
                            removed_bytes += _entry_info(part, filename).st_size
                            entries += 1
                            if apply:
                                os.unlink(filename, dir_fd=part)
                        if apply and _entry_info(part, _ENTRY) is None:
                            os.rmdir(name, dir_fd=fd)
                except (OSError, CacheMiss):
                    continue
    except CacheMiss as exc:
        status = str(exc)
    return {"status": status, "entries": entries, "bytes": removed_bytes}
