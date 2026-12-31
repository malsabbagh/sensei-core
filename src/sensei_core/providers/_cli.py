"""The models CLI reads explicit documents and can publish a new local selection."""

import hashlib
import json
import os
import stat
import sys
from dataclasses import asdict
from pathlib import Path
from secrets import token_hex

from ..cli import SingleValue
from ..config import ConfigError, _load, _parse, resolve
from ..state import StateError, _check_location
from . import Registry, RouteError, Selection, resolve_route


def _selection(args):
    modifiers = args.model, args.mode, args.reasoning, args.schemas, args.tools, args.limits
    if args.selection is not None:
        if any(value is not None for value in modifiers):
            raise RouteError("conflicting_selection")
        return Selection.from_document(_load(args.selection, Path.cwd())[0])
    document = {"version": 1, "model": args.model, "mode": args.mode}
    for key in ("reasoning", "schemas", "tools", "limits"):
        value = getattr(args, key)
        if value is not None:
            document[key] = _parse(value) if key == "limits" else value
    return Selection.from_document(document)


def _selection_file(target, route, apply):
    if os.name != "posix":
        raise RouteError("unsupported_platform")
    path = Path(target)
    if not path.is_absolute() or not path.name or ".." in path.parts or "\0" in target:
        raise RouteError("invalid_target")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        directory = os.open(path.anchor, flags)
        try:
            for part in path.parts[1:-1]:
                _check_location(directory)
                child = os.open(part, flags, dir_fd=directory)
                os.close(directory)
                directory = child
            _check_location(directory)
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise RouteError("unsafe_target")
            try:
                os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise RouteError("target_exists")

            try:
                selection = (json.dumps(route.selection.to_document(), sort_keys=True, allow_nan=False)
                             + "\n").encode("utf-8")
                route_binding = asdict(route)
                del route_binding["credential_ref"]
                binding = {
                    "version": 1, "target": str(path), "route": route_binding,
                    "directory": [info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_ctime_ns],
                    "selection_sha256": hashlib.sha256(selection).hexdigest(),
                }
                encoded = json.dumps(binding, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
            except (TypeError, ValueError):
                raise RouteError("invalid_preview_binding") from None
            preview = hashlib.sha256(encoded).hexdigest()
            if apply is None:
                return {"status": "preview", "preview_id": preview, "route": route.explain()}
            if apply != preview:
                raise RouteError("preview_mismatch")
            _publish(directory, path.name, selection)
            return {"status": "created", "route": route.explain()}
        finally:
            os.close(directory)
    except (OSError, StateError):
        raise RouteError("target_unavailable") from None


def _publish(directory, target, selection):
    temporary = ".sensei-model-" + token_hex(16)
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory,
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(selection)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, target, src_dir_fd=directory, dst_dir_fd=directory)
    finally:
        os.unlink(temporary, dir_fd=directory)


def _models(args):
    try:
        registry = Registry.from_document(_load(args.registry, Path.cwd())[0])
        if args.models_command == "list":
            result = registry.list_models()
        else:
            plan = resolve(
                profile=args.profile, project=args.project, trust_project=args.trust_project,
                environment=os.environ, invocation=_parse(args.settings) if args.settings is not None else None,
            )
            route = resolve_route(
                registry, plan, _selection(args),
                trusted_origins=tuple(args.trust_origin), trusted_executables=tuple(args.trust_executable),
                selection_source="profile" if args.selection is not None else "invocation",
            )
            result = (
                _selection_file(args.target, route, args.apply)
                if args.models_command == "edit" else route.explain()
            )
    except (ConfigError, RouteError) as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        return 1
    except OSError:
        print(json.dumps({"error": "local_input_unavailable"}), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


def add_cli(commands):
    models = commands.add_parser("models", help="Inspect explicit model profiles")
    actions = models.add_subparsers(dest="models_command", required=True)
    for name in ("list", "explain", "edit"):
        parser = actions.add_parser(name)
        parser.add_argument("--json", action="store_true", required=True)
        parser.add_argument("--registry", action=SingleValue, required=True)
        parser.set_defaults(handler=_models)
        if name == "list":
            continue
        for option in ("profile", "project", "settings", "selection", "model", "reasoning", "limits"):
            parser.add_argument("--" + option, action=SingleValue)
        parser.add_argument("--mode", action=SingleValue, choices=("api", "cli"))
        parser.add_argument("--trust-project", action="store_true")
        parser.add_argument("--trust-origin", action="append", default=[])
        parser.add_argument("--trust-executable", action="append", default=[])
        parser.add_argument("--schemas", action="store_true", default=None)
        parser.add_argument("--tools", action="store_true", default=None)
        if name == "edit":
            parser.add_argument("--target", action=SingleValue, required=True)
            parser.add_argument("--apply", action=SingleValue, metavar="PREVIEW_ID")
