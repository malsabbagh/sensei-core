# Host-authorized API transport

Core provides two byte-preserving, non-streaming JSON adapters. The
configured host owns route authorization, budgets, the operation journal,
credential lookup and HTTP. Importing the module performs no network probe.

| Wire profile | Native fixture shapes | Core support |
| --- | --- | --- |
| `chat-completions` | Manager's DeepSeek and OpenRouter declarations, QA's OpenAI-compatible JSON planner, and Review's OpenAI-compatible fixture | One text result, `max_tokens` or `max_completion_tokens`, the selected reasoning effort, optional JSON object mode and compatible token counters |
| `ollama-chat` | QA's Ollama planner and Review's Ollama response and token shapes | One text result, `options.num_predict`, optional JSON object mode and evaluation counters |

The parity table describes synthetic wire shapes checked against local
product sources. End-to-end product parity and live provider behavior
require product qualification. Tool execution, server-sent events, inline
media, arbitrary extra request fields and different endpoint paths are
unsupported. The JSON object modes decode objects. The product owns
application-level schema validation.

## Preparing an authorized operation

Prepare the complete request with the same final route alias and attempt
that the host will authorize. Bind the host grant to the exact prepared
packet and resolved route. This example expects an already authorized
L1 route and a host wired to a local admission and dispatch journal.

```python
from sensei_core.privacy import Boundary, PrivacySession
from sensei_core.providers.api import Admission, HostGrant, submit

with PrivacySession() as task:
    privacy = Boundary(task)
    body = {
        "model": route.profile.model_id,
        "messages": [{"role": "user", "content": "Summarize the synthetic example."}],
        "max_tokens": 40,
    }
    packet = privacy.prepare(
        "model", body, route="review.example", attempt=1, capacity=2048,
    )
    grant = HostGrant(
        "synthetic-op", route, "review.example", 1, packet,
        "chat-completions", Admission(2048, 2048, 40, 3),
    )
    # The host's product authorization flow issues and records this exact grant.
    outcome = submit(privacy, route=route, packet=packet, grant=grant, host=host)
    safe_record = outcome.to_dict()
```

The host first independently admits the verified request and atomically
consumes the issued grant. It must reject any missing, mismatched, expired
or already consumed grant. For a negative example, resubmitting the same
grant returns `not_sent` with `grant_unavailable` and causes no second HTTP
attempt. The original host journal must survive any retry or reconciliation
workflow that spans processes. Core does not open a journal or mint
authorization.

After those checks, the host resolves the route's declared credential
reference and sends the same body bytes to the exact approved URL. The
host enforces the granted timeout across transmission and response reads,
revalidates destination and budget, rejects redirects and disables transport
retries. Count provider-specific input tokens and total spend in host
admission using the already filtered bytes. Keep headers and credential
values ephemeral. The host calls `mark_sent` before the first action that
could transmit bytes. It returns a bounded JSON response stream with known
completion. Core closes a closable stream on every outcome.

## Delivery and usage

- `not_sent` means the configured host reported no possible network
  transmission. A denial, invalid request, rejected binding or pre-send
  timeout cannot implicitly trigger another attempt.
- `rejected` means the host received a 4xx response other than 408. Provider
  error content is discarded.
- `acknowledged` means a supported response was read. The optional material
  in `outcome.response` passed the response privacy boundary. A
  `response_withheld` result has no reusable response.
- `unknown` means the send may have happened and lacks usable confirmation.
  A post-send timeout, interrupted read, invalid success response, redirect
  or server error must be reconciled through the original host.

Grant consumption records use of the one-use authorization. `mark_sent`
records possible network transmission. A budget transition or credential
lookup can fail between those steps, producing `not_sent` with a consumed
grant. The original host retains the grant's consumed state and the delivery
outcome for that operation. Any applicable product reservation is released
only if its ledger confirms release.

Every outcome retains the safe local operation ID. Response telemetry
omits provider request IDs, traces, headers and content. Optional usage
units map provider counts to U1 `Units`, including known overlapping
cached or reasoning subsets. The original host supplies its own stable
event and request identities when committing a U1 receipt. Missing or
unknown counters remain unavailable.

Disable this optional adapter route to roll back. Keep product-owned
credentials, original dispatch journal and independent acceptance decisions.
