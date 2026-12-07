# Developer Integration Guide

You can embed **`dw-mcp-guard`** (`1.3.5`) directly inside any standalone Python `>= 3.11` MCP server — with **zero external dependencies** and without running DW Core.

> **Back to overview**: [README](../README.md) · **Reference server**: [`examples/pme_server.py`](../examples/pme_server.py) · **Blueprint (FR)**: [`BLUEPRINT-PME.md`](../BLUEPRINT-PME.md)

---

## Standalone Embedding Architecture

```mermaid
flowchart LR
    Host["Your Python MCP Service<br/>(Tool Handlers + Domain Logic)"] --> App["GuardedMcpApp<br/>(JSON-RPC 2.0 + Scopes + Schemas)"]
    Policy["GuardPolicy<br/>(raw_verbs, budgets, locale)"] --> App
    App --> Transports{"Transports"}
    Transports --> Stdio["serve_stdio()<br/>(worker pool + cancel)"]
    Transports --> HTTPS["create_http_servers()<br/>(BoundedThreadingHTTPServer + TLS 1.2+)"]
    HTTPS --> Auth["ScopedBearerAuth / OAuth 2.1<br/>(0600 JSON, RFC 9728 / 7662 / 8707)"]
    App --> Metrics["GuardTelemetry<br/>(Prometheus /metrics + journal)"]
    Host -. "optional HITL" .-> Webhook["WebhookHitlAdapter<br/>(HTTPS + HMAC-SHA256)"]
```

---

## Before & After: Hardening a Tool Handler

Instead of writing ad-hoc JSON-RPC parsing, token checks, and output regexes, wrap your tool handler in `ToolDef` + `GuardedMcpApp`:

<details>
<summary>Minimal HTTPS + Bearer auth example (expandable)</summary>

```python
from pathlib import Path
from dw_mcp_guard import (
    GuardPolicy,
    GuardTelemetry,
    GuardedMcpApp,
    OutputGuard,
    ScopedBearerAuth,
    ToolDef,
    ToolOutcome,
    build_tls_context,
    create_http_servers,
)

def read_audit_log(args, identity):
    # Return raw text; OutputGuard sanitizes secrets/injections & wraps raw_verbs
    return ToolOutcome(
        verb="read_audit_log",
        args_summary=f"lines={args.get('lines', 20)}",
        raw_text="INFO ok\nAuthorization: Bearer sk-demo-secret-1234567890",
        exit_code=0,
    )

policy = GuardPolicy(
    raw_verbs=frozenset({"read_audit_log"}),
    operator_label="the platform team",
    locale="en",
)

app = GuardedMcpApp(
    server_name="internal-ops-mcp",
    tools=[
        ToolDef(
            name="read_audit_log",
            description="Read recent sanitized service logs.",
            input_schema={
                "type": "object",
                "properties": {"lines": {"type": "integer", "minimum": 1, "maximum": 200}},
                "additionalProperties": False,
            },
            scopes=frozenset({"ro"}),
            handler=read_audit_log,
        )
    ],
    output_guard=OutputGuard(policy),
    telemetry=GuardTelemetry(server_name="internal-ops-mcp", journal_sink=None),
)

# tokens.json must have chmod 0600
auth = ScopedBearerAuth(Path("/etc/mcp/tokens.json"))
ssl_ctx = build_tls_context("/etc/mcp/cert.pem", "/etc/mcp/key.pem")
mcp_srv, metrics_srv = create_http_servers(
    app,
    auth=auth,
    host="127.0.0.1",
    port=8443,
    metrics_host="127.0.0.1",
    metrics_port=9108,
    ssl_context=ssl_ctx,
    trusted_proxies=("127.0.0.1",),
)
```

</details>

---

## Dual-Era MCP Protocol Support

`GuardedMcpApp` supports both generations of MCP clients automatically (`dw_mcp_guard/mcp_server.py`):

- **Stateful revisions (`2024-11-05`, `2025-03-26`, `2025-06-18`)**: Negotiated via `initialize`, `ping`, `tools/list`, and `tools/call`.
- **Stateless revision (`2026-07-28`)**: Carries `io.modelcontextprotocol/protocolVersion` and `clientCapabilities` in `_meta`, enforces `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` headers, returns `ttlMs` + `cacheScope: "private"` on `tools/list`, and streams `notifications/progress` over SSE with automatic stream-close cancellation.

See [`examples/pme_server.py`](../examples/pme_server.py) and [`BLUEPRINT-PME.md`](../BLUEPRINT-PME.md) for a complete dual-profile (`/mcp/ro` + `/mcp/ops`) deployment with OAuth 2.1 metadata, signed HITL webhooks, and Prometheus `/metrics`.
