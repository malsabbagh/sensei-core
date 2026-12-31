# Four-product privacy composition check

From outside the checkout, run the no-argument script with an interpreter
that already has the Core, Code, Manager, QA and Review wheels and their
runtime dependencies installed.

```sh
python -I -B /absolute/path/to/evaluation/snapshots/check_privacy.py
```

The script emits a single JSON report and exits zero when all four product
checks pass. An unavailable package, failed check, or a projected payload
held at verification returns a nonzero status. A Python audit hook refuses
socket and subprocess effects during the check. The script uses synthetic
in-memory inputs and emits only fixed statuses.

Each product enters its own real P2 session and uses that session's
`require_clean` method at the outbound privacy boundary. The check verifies
that clean data and a projected synthetic email are allowed. It also checks
that the raw email, a revoked grant, an alias from a prior task, a forged
alias and a generic mask are held. The separate unbound verifier still
holds a previously issued alias.

This exercises Code's packet confirmation, Manager's projected planner and
wire guards, QA's projection and shared artifact screening, and Review's
model envelope checks. It provides evidence for those callbacks with the
included synthetic inputs. Transport execution, deployment and broader
recognizer coverage require separate qualification.

Run `python -I -B /absolute/path/to/evaluation/snapshots/privacy_score.py`
in the same environment for a separate comparison of the P1 classifier,
the P2 projection and seven installed native modules. The corpus includes
17 sensitive cases and six negative controls in the baseline, with six
more sensitive and six negative controls in the challenge. A miss means a
synthetic marker survived the particular module transformation, or that the
classifier did not flag the case. A false positive means the negative was
changed or flagged. Withholding a packet on policy block counts as detection.
These are per-module observations. The complete host also has independent
checks, permissions and dispatch decisions. An adapter error is unverified.
