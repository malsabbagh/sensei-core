"""Standalone v1 conformance generator for consumer tests. No Core imports."""

import argparse
import hashlib
import json


def digest(text):
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


STATUSES = {
    "success": "ok",
    "refusal": "unsupported",
    "incomplete": "missing_evidence",
    "denied": "policy_denied",
    "tampered": "invalid",
}


def generate(case):
    if case not in STATUSES:
        raise ValueError("unknown example")
    required = ["envelope.v1"]
    if case == "refusal":
        required.append("unknown.v2")
    payload = {
        "kind": "example-manifest.v1",
        "items": [{"id": "item-01", "digest": digest("synthetic-item")}],
    }
    record = {
        "version": {"major": 1, "minor": 0},
        "features": {"required": required, "optional": ["preview.v2"]},
        "producer": {"id": "example-producer", "version": "1.0.0"},
        "repository": {
            "id": "example-repo",
            "trees": [{"role": "base", "oid": "1" * 40}, {"role": "head", "oid": "2" * 40}],
        },
        "scope_digest": digest("synthetic-scope"),
        "policy": {
            "id": "example-policy.v1",
            "digest": digest("synthetic-policy"),
            "decision": "deny" if case == "denied" else "allow",
        },
        "provenance": {
            "extractor": "example-extractor.v1",
            "evidence_digest": digest("synthetic-evidence"),
        },
        "coverage": "partial" if case == "incomplete" else "complete",
        "redaction": "passed",
        "payload": payload,
        "content_digest": digest(canonical(payload)),
    }
    record["identity"] = digest(canonical(record))
    if case == "tampered":
        payload["items"][0]["digest"] = digest("changed-item")
    return json.dumps(record, indent=2) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=STATUSES)
    print(generate(parser.parse_args().case), end="")
