"""Compare synthetic classifications and transformations. No product is required."""

import argparse
import json
import os
import subprocess
import sys
from copy import deepcopy
from functools import partial
from importlib import import_module
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory

from sensei_core.privacy import assess, cases

# Each tuple pins a commit, package root, dependencies and measured modules.
PEERS = {
    "manager": (
        "8ebfba8170aaada6367898af32461f87fa43a90a",
        "manager_sensei",
        ("core",),
        ("privacy_sanitizer", "local_sanitizer"),
    ),
    "code": (
        "ac7c0a39e5d0107bdd856296cd9d3a9e47d9a27b",
        "src/code_sensei",
        ("errors", "paths", "validation"),
        ("sanitization", "local_sanitizer"),
    ),
    "review": (
        "c0c08c5a08323c21f237150d715b40d0a8ffa121",
        "src/review_sensei",
        ("errors",),
        ("sanitization",),
    ),
    "qa": (
        "8cfc9d0c788ac1b25a30fefe0cc62e489c4d0bc0",
        "qasensei_v2",
        ("common",),
        ("planner/sanitizer", "local_sanitizer"),
    ),
}


def transform(product, route, module, packet):
    if route == "local_sanitizer":
        return module.LocalSanitizer().project(packet)[0]
    if product == "manager":
        return module.SanitizerSession().sanitize_payload(packet, call_path="fixture")[0]
    if product == "code":
        session = module.SanitizationSession(task_scope="fixture")
        return session.sanitize_structure(packet, path_label="fixture")
    if product == "review":
        return module.sanitize_structured_value(packet, surface="primary_review")[0]
    if product == "qa":
        return module.BuiltinLocalSanitizer().sanitize_packet(packet)[0]
    raise ValueError("unsupported product")


def score(detect, *, only=None, suite="baseline"):
    """Only aggregate counts leave the runner. No labels go to the detector."""
    results = {}
    for case in cases(suite=suite):
        category = case["category"]
        if only and category != only:
            continue
        row = results.setdefault(
            category, {"positive": 0, "negative": 0, "misses": 0, "false_positives": 0}
        )
        positive = case["expected"] != "continue"
        row["positive" if positive else "negative"] += 1
        observed = detect(deepcopy(case["packet"]))
        if type(observed) is bool:
            hit = observed
        elif positive:
            rendered = json.dumps(observed, ensure_ascii=False)
            hit = not any(marker in rendered for marker in case["markers"])
        else:
            hit = observed != case["packet"]
        row["misses"] += int(positive and not hit)
        row["false_positives"] += int(not positive and hit)
    return {"status": "measured", "categories": results}


def read_pinned(repo, ref, filename):
    # A missing object must never initiate a lazy fetch, even in a partial clone.
    return subprocess.run(
        ["git", "--no-replace-objects", "-C", repo, "cat-file", "blob", f"{ref}:{filename}"],
        env={
            "PATH": os.environ.get("PATH", os.defpath),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_ALLOW_PROTOCOL": "",
        },
        check=True,
        capture_output=True,
        timeout=10,
    ).stdout


def run_peer(product, repo, *, suite="baseline"):
    ref, root, support, routes = PEERS[product]
    # Use a private package name so ambient or editable installations can't
    # supply missing files. Skip unrelated package initializers and providers.
    package = "_p1_" + product
    result = {route: {"status": "unverified"} for route in routes}
    if repo is None:
        return result
    with TemporaryDirectory() as folder:
        base = Path(folder) / package
        base.mkdir()
        (base / "__init__.py").touch()
        for module in (*support, *routes):
            source = base / f"{module}.py"
            source.parent.mkdir(exist_ok=True)
            (source.parent / "__init__.py").touch()
            try:
                source.write_bytes(read_pinned(repo, ref, f"{root}/{module}.py"))
            except (OSError, subprocess.SubprocessError):
                continue
        sys.path.insert(0, folder)
        try:
            for route in routes:
                try:
                    module = import_module(package + "." + route.replace("/", "."))
                    result[route] = score(partial(transform, product, route, module), suite=suite)
                    result[route]["source_bytes"] = (base / f"{route}.py").stat().st_size
                except Exception:  # noqa: BLE001 - optional adapters have independent error types
                    # Product errors may include inputs or machine paths.
                    result[route] = {"status": "unverified", "reason": "adapter_failed"}
        finally:
            sys.path.remove(folder)
            for name in tuple(sys.modules):
                if name == package or name.startswith(package + "."):
                    del sys.modules[name]
    return result


def syntax_only(packet):
    from email_validator import EmailNotValidError, validate_email

    if isinstance(packet, dict):
        return any(syntax_only(value) for value in packet.values())
    if isinstance(packet, list):
        return any(syntax_only(item) for item in packet)
    for token in packet.split() if isinstance(packet, str) else ():
        if "@" not in token:
            continue
        try:
            validate_email(token, check_deliverability=False)
            return True
        except EmailNotValidError:
            pass
    return False


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid privacy options. Use --help.\n")


def main():
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--suite", choices=("baseline", "challenge"), default="baseline")
    parser.add_argument("--peers", type=Path, help="trusted parent of the four *-sensei clones")
    parser.add_argument(
        "--email-validator", action="store_true", help="opt into local syntax checks"
    )
    args = parser.parse_args()
    report = {
        "suite": args.suite,
        "core": score(lambda p: assess(p)["action"] != "continue", suite=args.suite),
    }
    for product, (ref, *_) in PEERS.items():
        repo = args.peers / f"{product}-sensei" if args.peers else None
        report[product] = {"revision": ref, "routes": run_peer(product, repo, suite=args.suite)}
    report["email_validator"] = {"status": "unverified"}
    if args.email_validator and args.suite == "baseline":
        try:
            if version("email-validator") == "2.4.0":
                report["email_validator"] = score(syntax_only, only="email", suite=args.suite)
        except Exception:  # noqa: BLE001 - optional adapters have independent error types
            report["email_validator"] = {"status": "unverified", "reason": "adapter_failed"}
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
