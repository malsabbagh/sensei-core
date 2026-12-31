"""Compare the seven native module surfaces with P1 and P2 on the same synthetic labels."""

import json
import sys
from functools import partial
from importlib import import_module
from pathlib import Path

from sensei_core.privacy import PrivacyError, PrivacySession, assess


def project(packet):
    with PrivacySession() as task:
        try:
            return task.sanitize(packet)
        except PrivacyError as error:
            if str(error) == "policy_block":
                return True
            raise


def aggregate(measurement):
    rows = measurement["categories"].values()
    return {
        column: sum(row[column] for row in rows)
        for column in ("positive", "negative", "misses", "false_positives")
    }


def run():
    # P1 owns the labels, marker logic and adapter calls. Do not import any peer checkout.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "privacy"))
    from compare import PEERS, score, transform

    checks = {
        "core_p1": lambda packet: assess(packet)["action"] != "continue",
        "core_p2": project,
    }
    for product, (_, root, _, routes) in PEERS.items():
        for route in routes:
            name = Path(root).name + "." + route.replace("/", ".")
            checks[name] = partial(transform, product, route, import_module(name))
    result = {}
    for suite in ("baseline", "challenge"):
        rows = {}
        for name, function in checks.items():
            try:
                rows[name] = aggregate(score(function, suite=suite))
            except Exception:  # noqa: BLE001 - independent adapters may include content in exceptions
                rows[name] = {"status": "unverified"}
        result[suite] = rows
    return result


if __name__ == "__main__":
    report = run()
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(int(any(rows["core_p2"].get("misses") != 0 for rows in report.values())))
