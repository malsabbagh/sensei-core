"""Write-once publication to an operator-supplied private directory."""

import os
import secrets
import stat
from contextlib import contextmanager, suppress
from pathlib import Path

from ..state import _check_location
from .wire import MAX_BYTES, SnapshotError, check


@contextmanager
def directory_fd(path, *, private=True):
    path = Path(path)
    check(
        os.name == "posix" and path.is_absolute() and ".." not in path.parts and path.name, "denied"
    )
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open(path.anchor, flags)
    try:
        for component in path.parts[1:]:
            nxt = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
            if private:
                _check_location(fd)
        if private:
            info = os.fstat(fd)
            check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, "denied")
        yield fd
    finally:
        os.close(fd)


def read_at(directory, name, *, private=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_BYTES, "invalid")
        if private:
            check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600, "denied")
        raw = stream.read(MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
        check(
            len(raw) == info.st_size == after.st_size
            and (info.st_mtime_ns, info.st_ctime_ns) == (after.st_mtime_ns, after.st_ctime_ns)
        )
        return raw


def read_document(filename):
    path = Path(os.path.abspath(filename))
    check(".." not in Path(filename).parts, "denied")
    with directory_fd(path.parent, private=False) as fd:
        return read_at(fd, path.name)


def publish(path, name, raw):
    """No replacement or truncation, including under concurrent publication."""
    try:
        with directory_fd(path) as directory:
            tmp = ".publish-" + secrets.token_hex(16)
            descriptor = os.open(
                tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory
            )
            try:
                with os.fdopen(descriptor, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                try:
                    os.link(
                        tmp, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False
                    )
                except FileExistsError:
                    check(read_at(directory, name, private=True) == raw, "invalid")
                os.fsync(directory)
            except BaseException:
                # Deletion failure must preserve the original publication failure.
                with suppress(OSError):
                    os.unlink(tmp, dir_fd=directory)
                raise
            else:
                with suppress(FileNotFoundError):
                    os.unlink(tmp, dir_fd=directory)
    except SnapshotError:
        raise
    except (OSError, ValueError):
        raise SnapshotError("denied") from None
    return Path(path) / name
