"""Command dispatch. Diagnostics must never echo operator input."""

import argparse
import json
import os
import sys

from . import __version__


class SingleValue(argparse.Action):
    """Repeated flags must not discard an earlier path or restrictions."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("duplicate argument")
        setattr(namespace, self.dest, values)


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, message):
        self.exit(2, "Invalid arguments. See sensei-core --help.\n")


def _doctor(args):
    from .workspace import doctor_workspace

    workspace = doctor_workspace(args.sensei_dir, config=args.config)
    print(
        json.dumps(
            {
                "version": __version__,
                "python": ".".join(map(str, sys.version_info[:2])),
                "private_init_supported": os.name == "posix",
                "offline": True,
                "workspace": workspace,
            },
            sort_keys=True,
        )
    )
    return workspace.get("inspection", {}).get("exit_code", 0)


def _init(args):
    from .state import StateError, initialize

    try:
        print(initialize(args.root, dry_run=args.dry_run))
    except StateError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


def main(argv=None) -> int:
    from . import workspace

    parser = Parser(prog="sensei-core", description="Offline Sensei operator tools.")
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    commands = parser.add_subparsers(required=True)
    doctor = commands.add_parser(
        "doctor", help="Report local capabilities without probing services"
    )
    doctor.add_argument("--json", action="store_true", required=True)
    workspace.add_doctor_args(doctor)
    doctor.set_defaults(handler=_doctor)

    init = commands.add_parser("init", help="Create an empty private state root")
    init.add_argument(
        "--root",
        action=SingleValue,
        required=True,
        help="Absolute physical path outside source repositories",
    )
    init.add_argument(
        "--dry-run", action="store_true", help="Inspect without creating the directory"
    )
    init.set_defaults(handler=_init)

    from . import activation, config, contracts, privacy, providers, usage
    from .artifacts import cli as artifact_cli
    from .context import packing
    from .knowledge import index, managed

    activation.add_cli(commands)
    contracts.add_cli(commands)
    config.add_cli(commands)
    privacy.add_cli(commands)
    providers.add_cli(commands)
    usage.add_cli(commands)
    workspace.add_cli(commands)
    packing.add_cli(commands)
    knowledge = commands.add_parser("knowledge", help="Manage bounded offline knowledge")
    operations = knowledge.add_subparsers(required=True)
    index.add_cli(operations)
    managed.add_managed_cli(operations)
    artifact_cli.add_cli(operations)
    args = parser.parse_args(argv)
    return args.handler(args)
