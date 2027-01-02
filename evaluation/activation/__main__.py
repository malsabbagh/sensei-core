"""CLI entry point for black-box E2E activation conformance (`python3.14 -B -m evaluation.activation`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from .contract import DISTRIBUTIONS, ActivationValidationError, canonical_digest, read_campaign_file
from .controls import build_synthetic_campaign, run_negative_controls
from .evaluate import evaluate_campaign
from .render import render_markdown_summary


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, f"Invalid activation conformance arguments: {message}\n")


def _parse_wheels(values: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in values:
        dist, sep, path = item.partition("=")
        if not sep or dist not in DISTRIBUTIONS or not path or dist in result:
            raise ActivationValidationError("invalid_wheel_argument")
        result[dist] = path
    return result


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-activation-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__, allow_abbrev=False)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", help="Path to a sensei.activation-campaign/1 JSON input file.")
    source.add_argument(
        "--fixture",
        action="store_true",
        help="Run against the self-contained synthetic CI conformance fixture.",
    )
    parser.add_argument(
        "--wheel",
        action="append",
        default=[],
        metavar="DIST=PATH",
        help="Optional wheel file path to verify SHA-256 bytes against builds[DIST].wheel_sha256.",
    )
    parser.add_argument("--out-manifest", help="Write evaluated JSON manifest atomically to PATH.")
    parser.add_argument("--out-summary", help="Write rendered Markdown summary atomically to PATH.")
    parser.add_argument(
        "--run-controls",
        action="store_true",
        help="Run all 13 negative controls against the campaign and attach control results.",
    )
    args = parser.parse_args(argv)

    try:
        wheels = _parse_wheels(args.wheel)
        if args.fixture:
            if wheels:
                raise ActivationValidationError("fixture_cannot_bind_external_wheels")
            document = build_synthetic_campaign(include_code_linux=True, merged=True)
            manifest = evaluate_campaign(document)
        else:
            document = read_campaign_file(args.input)
            manifest = evaluate_campaign(document, input_path=args.input, wheel_paths=wheels)

        if args.run_controls:
            controls = run_negative_controls(document)
            manifest["negative_controls"] = controls
            if not controls["all_passed"]:
                manifest["violations"].append(
                    {"suite": "controls", "code": "negative_control_failed"}
                )
                manifest["decision"] = "invalid"
                manifest["exit_code"] = 2
            # Recompute manifest_digest after attaching controls
            manifest.pop("manifest_digest", None)
            manifest["manifest_digest"] = canonical_digest(manifest)
    except ActivationValidationError as exc:
        print(json.dumps({"status": "invalid", "reason": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    # Never emit valid output files when the campaign itself is invalid
    if manifest["exit_code"] != 2:
        if args.out_manifest:
            _atomic_write_text(
                Path(args.out_manifest),
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            )
        if args.out_summary:
            _atomic_write_text(Path(args.out_summary), render_markdown_summary(manifest))

    print(json.dumps(manifest, sort_keys=True))
    return int(manifest["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
