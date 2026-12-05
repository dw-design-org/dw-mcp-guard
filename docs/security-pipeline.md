# Security Pipeline & Decision Tree

**`dw-mcp-guard`** (`1.3.4`) enforces a deterministic, fail-closed request and response pipeline inside any Python MCP server or gateway using **only** the Python `>= 3.11` standard library.

> **Back to overview**: [README](../README.md) · **Next**: [OutputGuard & CaMeL-lite Taint](output-guard-and-taint.md)

---

## 5-Stage Fail-Closed Runtime Pipeline

```mermaid
flowchart LR
    Client["MCP Client<br/>(stdio | Streamable HTTPS)"] --> S1["01 / Ingress<br/>ScopedBearerAuth · OAuth 2.1<br/>CIDR extract_client_ip · RateLimiter"]
    S1 --> S2["02 / Pre-Call<br/>Tool Scope · inputSchema<br/>CircuitBreaker · CaMeL-lite Taint"]
    S2 --> S3["03 / Execution<br/>Tool Handler / ctx.report_progress<br/>WebhookHitlAdapter (HMAC) · oneOf HITL"]
    S3 --> S4["04 / Egress<br/>OutputGuard (content + structured)<br/>outputSchema check · Budget cap"]
    S4 --> S5["05 / Audit & Provenance<br/>Record TaintSource · GuardEvent<br/>Prometheus /metrics + journal"]
    S5 --> Client
```

---

## Native Decision Tree (`GuardedMcpApp`)

The flowchart below mirrors the exact decision points implemented in `dw_mcp_guard/mcp_server.py`:

```mermaid
flowchart TD
    Req["Incoming JSON-RPC tools/call"] --> Auth{"1. Route Scope &<br/>Client Scope valid?"}
    Auth -- "No" --> ErrScope["JSON-RPC -32602 / HTTP 403<br/>scope_denied"]
    Auth -- "Yes" --> ValMode{"2. input_validation == strict<br/>schema violations?"}

    ValMode -- "Yes" --> ErrSchema["isError=true (invalid_input)<br/>Record failure + GuardEvent"]
    ValMode -- "No / log / off" --> CB{"3. CircuitBreaker.is_open<br/>(client, tool, target_key)?"}

    CB -- "Open (2+ failures)" --> ErrCB["isError=true (circuit_open)<br/>Block retry loop"]
    CB -- "Closed" --> Sink{"4. tool.taint_sink == True<br/>AND client == SUSPICIOUS?"}

    Sink -- "Matches targeted/any" --> ErrTaint["isError=true (taint_blocked)<br/>Emit GuardEvent"]
    Sink -- "Clean / untainted / non-sink" --> Exec["5. Invoke tool.handler(args, identity[, ctx])"]

    Exec --> IsRefusal{"outcome.policy_refusal<br/>or outcome.hitl_ref?"}
    IsRefusal -- "Yes" --> SkipCB["Do NOT trip CircuitBreaker<br/>Emit GuardEvent if policy_refusal"]
    IsRefusal -- "No (error)" --> TripCB["Record failure in CircuitBreaker"]
    IsRefusal -- "No (ok)" --> ResetCB["Reset CircuitBreaker"]

    SkipCB --> OutG["6. OutputGuard<br/>filter_text + sanitize_data"]
    TripCB --> OutG
    ResetCB --> OutG

    OutG -- "GuardFailureError" --> FailClosed["Fail-closed JSON-RPC error<br/>Zero raw text leaked"]
    OutG -- "Sanitized" --> OutSchema{"7. output_validation == strict<br/>matches _envelope_schema?"}

    OutSchema -- "Mismatch" --> FailOut["Fail-closed error<br/>Block non-conforming output"]
    OutSchema -- "Valid" --> RecordTaint["8. Record TaintTracker<br/>(untrusted / suspicious) -> Respond"]
```

---

## `dw-mcp-guard` vs. `DW Core`: Responsibility Split

`dw-mcp-guard` is the **embedded security kernel**; **DW Core** builds gateway-level governance on top of it:

| Capability | `dw-mcp-guard` (Standalone Library) | `dw-core` (Governance Gateway) |
|---|---|---|
| **Auth, OAuth 2.1, CIDR proxy check, Rate Limit** | Built-in (`auth.py`, `oauth.py`, `mcp_server.py`) | Inherited directly |
| **Bounded HTTP/TLS & `stdio` worker pool** | Built-in (`BoundedThreadingHTTPServer`, `serve_stdio`) | Inherited directly |
| **`inputSchema` / `outputSchema` (`oneOf` HITL envelope)** | Built-in (`schema.py`, `mcp_server.py`) | Inherited + per-server strict override |
| **`OutputGuard` & `CaMeL-lite` `TaintTracker`** | Built-in (`output_guard.py`, `taint.py`) | Inherited + chunked arg identifier extraction |
| **`CircuitBreaker` & `GuardTelemetry` (`/metrics`)** | Built-in (`circuit_breaker.py`, `telemetry.py`) | Inherited directly |
| **Out-of-band HITL Adapter** | `WebhookHitlAdapter` (HMAC-SHA256) | Built-in SQLite 5-tuple binding + `DW Approve` web UI + CLI |
| **Declarative TOML Policy Guard & `PolicyReloader`** | `GuardPolicy` (in-process dataclass) | Added in `dw_core.policy` |
| **Upstream Proxy, Tool Registry Pinning & Quarantine** | — (runs inside your server) | Added in `dw_core.proxy` & `dw_core.registry` |
| **SHA-256 Hash-Chained SQLite Ledger, Shadow Mode, Policy Replay** | — | Added in `dw_core.ledger` & `dw_core.onboarding` |
