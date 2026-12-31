"""Bounded descriptor-relative reads of workspace v1 files."""

import errno
import json
import math
import os
import re
import stat
import sys
from contextlib import contextmanager
from pathlib import Path

METADATA_LIMIT = 1_048_576
ARTIFACT_LIMIT = 16 * METADATA_LIMIT
ARTIFACT_TOTAL_LIMIT = 64 * METADATA_LIMIT
ARRAY_LIMIT = 128

_SECRET = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"|\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"
    r"|\bglpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])"
    r"|\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"
    r"|\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}"
    r"|(?i:\bbearer\s+[A-Za-z0-9._~+/=-]{8,})",
    re.ASCII,
)
_KEY_SEPARATORS = re.compile(r"[-_ ]")
_SENSITIVE_KEYS = frozenset({
    "apikey", "apitoken", "accesstoken", "authtoken", "bearertoken", "idtoken",
    "refreshtoken", "sessiontoken", "token", "privatekey", "sshprivatekey",
    "clientsecret", "secret", "credential", "credentials", "password", "passwd",
    "passphrase", "authorization", "cookie", "setcookie", "rawprompt",
})


class Refusal(ValueError):
    """A reason code safe to return without the rejected value."""

    def __init__(self, reason, status="invalid"):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def require(condition, reason="invalid_workspace_contract", status="invalid"):
    if not condition:
        raise Refusal(reason, status)


def supported():
    return (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
    )


def local_path(value):
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    require(
        type(value) is str and bool(value.strip()) and "\0" not in value,
        "invalid_workspace_root",
    )
    # Resolve relative input without collapsing a symlink followed by '..'.
    try:
        path = Path(value).absolute()
    except OSError:
        raise Refusal("invalid_workspace_root") from None
    require(path.anchor == "/", "unsafe_workspace_path")
    if sys.platform == "darwin" and len(path.parts) > 2 and path.parts[1] in {
        "tmp", "var", "etc",
    }:
        # The OS supplies these aliases. An alias used as the root itself is
        # still subject to the same no-symlink rule as every other root.
        alias = "/" + path.parts[1]
        physical = "/private" + alias
        try:
            target = os.readlink(alias)
        except OSError:
            target = None
        if target in (physical, physical.removeprefix("/")):
            path = Path("/private").joinpath(*path.parts[1:])
    return path


@contextmanager
def directory(parts, *, parent=None, missing="workspace_root_missing"):
    require(supported(), "secure_reader_unavailable", "unsupported")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    fd = None
    try:
        for part in parts:
            try:
                child = os.open(part, flags, dir_fd=parent if fd is None else fd)
            except FileNotFoundError:
                raise Refusal(missing, "missing_evidence") from None
            except (OSError, ValueError, UnicodeError):
                raise Refusal("unsafe_workspace_path") from None
            if fd is not None:
                os.close(fd)
            fd = child
        yield fd
    finally:
        if fd is not None:
            os.close(fd)


def _version(stat_result):
    return (
        stat_result.st_dev, stat_result.st_ino, stat_result.st_size,
        stat_result.st_mtime_ns, stat_result.st_ctime_ns, stat_result.st_mode, stat_result.st_nlink,
    )


def _read_error(error):
    return Refusal(
        "unsafe_workspace_path" if error.errno in (errno.ELOOP, errno.ENOTDIR)
        else "workspace_read_failed"
    )


def read_file(parent, name, *, missing, limit=METADATA_LIMIT, size=None, presence=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    try:
        registered = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        raise Refusal(missing, "missing_evidence") from None
    except OSError as error:
        raise _read_error(error) from None
    except ValueError:
        raise Refusal("unsafe_workspace_path") from None
    require(stat.S_ISREG(registered.st_mode), "unsafe_workspace_path")
    if presence:
        return

    try:
        fd = os.open(name, flags, dir_fd=parent)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode), "unsafe_workspace_path")
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            require(
                _version(registered) == _version(info) == _version(current),
                "evidence_changed_during_read",
                "incomplete",
            )
            require(size is None or info.st_size == size, "artifact_size_mismatch")
            require(info.st_size <= limit, "read_limit_exceeded", "unsupported")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(limit + 1)
            require(len(raw) <= limit, "read_limit_exceeded", "unsupported")
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            require(
                len(raw) == info.st_size
                and _version(info) == _version(os.fstat(fd)) == _version(current),
                "evidence_changed_during_read",
                "incomplete",
            )
            return raw
        finally:
            os.close(fd)
    except FileNotFoundError:
        raise Refusal("evidence_changed_during_read", "incomplete") from None
    except OSError as error:
        raise _read_error(error) from None
    except Refusal:
        raise
    except ValueError:
        raise Refusal("unsafe_workspace_path") from None


def _object(pairs):
    value = dict(pairs)
    if len(pairs) != len(value):
        raise ValueError
    return value


def _no_constant(_):
    raise ValueError


def _finite_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError
    return value


def parse(raw, *, invalid="invalid_workspace_json", object_required=True):
    try:
        doc = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_no_constant,
            parse_float=_finite_float,
        )
    except (ValueError, RecursionError):
        raise Refusal(invalid) from None
    require(not object_required or type(doc) is dict, invalid)
    return doc


def check_text(value):
    require(not _SECRET.search(value), "secret_leak_detected")


def check_redaction(doc):
    pending = [(doc, 0)]
    while pending:
        value, depth = pending.pop()
        require(depth <= 32, "read_limit_exceeded", "unsupported")
        if type(value) is str:
            check_text(value)
        elif type(value) is dict:
            for key, field in value.items():
                require(type(key) is str, "invalid_workspace_json")
                check_text(key)
                require(
                    _KEY_SEPARATORS.sub("", key.casefold()) not in _SENSITIVE_KEYS
                    or field is None or field is False or field == "",
                    "secret_leak_detected",
                )
                pending.append((field, depth + 1))
        elif type(value) is list:
            pending.extend((field, depth + 1) for field in value)
        else:
            require(value is None or type(value) in (bool, int, float), "invalid_workspace_json")
