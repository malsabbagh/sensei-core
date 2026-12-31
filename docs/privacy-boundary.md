# Final privacy boundary

Use a boundary after assembling the full JSON body and before the host
adapter calls a transport, writes a shared file, or exposes a tool view.
Keep product authorization and independent checks in the call path.

```python
from sensei_core.privacy import Attachment, Boundary, PrivacySession

with PrivacySession() as task:
    boundary = Boundary(task)
    prepared = boundary.prepare(
        "model",
        {"messages": [{"role": "user", "content": "Reply to demo@example.org"}]},
        route="review.example",
        attempt=1,
        capacity=4096,
        attachments=(Attachment("notes.txt", b"written by Mira Kitewell"),),
    )
    captured = []
    outcome = boundary.dispatch(
        prepared, channel="model", route="review.example", attempt=1,
        sink=captured.append,
    )
    assert b"example.org" not in captured[0]
    assert outcome.receipt.body_bytes == len(captured[0])
```

A negative example is a required attachment declared as
`Attachment("archive.bin", b"opaque", "application/octet-stream")`. Preparation
fails with `attachment_unsupported`. A changed prepared body, changed route,
changed attempt, or changed policy invalidates the binding before any sink call.

## Adapter contract

- Supply the actual JSON that the configured adapter will send. Core emits
  canonical UTF-8 bytes with sorted keys and compact separators. Dispatch
  gives the sink those exact immutable bytes. The adapter must preserve
  them and bind its real destination to the same local route alias. Static
  protocol framing, authentication and route authorization belong to the
  adapter. Include every dynamic prompt, schema and diagnostic in the
  screened body. Use the native projection for files.
- Supply dynamic metadata as a JSON object in the body or via the
  `metadata` argument. Use declared inline attachments with a clean relative
  name and UTF-8 text or JSON. Opaque attachments, recognized remote file
  handles and ad hoc workspace fields are refused. Additional vendor
  encodings and multipart requests need their own inspectable adapter contract.
- An attempt binds the channel, route alias, attempt number, policy,
  capacity, body digest and native file manifest. The binding is local to
  the boundary and never appears in the receipt. Core checks the encoded
  byte count after projection and again at the sink. For native routes the
  count includes UTF-8 file bytes and portable relative path bytes. Adapters
  must separately account for their transport framing, filesystem overhead
  and provider-specific token limits.
- Only route aliases in `approved_tools` may receive a tool view. Inline
  tool declarations need a `name` in that same allowlist. The product still
  controls execution and supplies only its approved scoped inputs.
- Native adapters must configure `native_routes`, provide an explicit
  `NativeWorkspace` of relative text files, and assert `isolated=True` only
  after enforcing confinement in the host adapter. Core gives a native sink
  the screened request bytes and verified file manifest. Materialize only
  that manifest in the confined workspace and deny access to the original
  workspace, unrestricted tools and undeclared channels. A working
  directory by itself provides no confinement. Core launches no process
  and creates no filesystem view.
- Set `response_capacity` to have dispatch return a separately screened
  response. The host sink returns a decoded JSON value or UTF-8 JSON bytes.
  Alternatively, call `receive` on a collected response before reuse. It
  projects nested containers into a fresh value and returns a sealed UTF-8
  snapshot. The decoded response remains available to its owner. Apply
  the appropriate channel to subsequent repairs, retries, embeddings,
  enrichment, tool results, logs, annotations, caches and handoffs.
  Receivers call `receive` with their own policy. Previously projected
  labels are masked when they return as untrusted input.
- Use `outcome.receipt.to_dict()` for telemetry. It contains a channel and
  byte and file counts. On failure report only the fixed privacy reason.
  After `sink_failed` or a rejected response, an adapter may already have
  attempted the send. The product owns reconciliation, attempt accounting
  and decisions about issuing another request.

This boundary checks declared JSON and UTF-8 channels using the
[P2 recognizers](privacy-projection.md). It does not establish that a native
sandbox is available or authenticate a remote endpoint. Disable the
optional adapter path to roll back, and retain the product's independent
checks and local source.
