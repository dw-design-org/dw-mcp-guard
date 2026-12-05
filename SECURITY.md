# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.3.x` | Security & bug fixes |
| `< 1.3` | Unsupported (upgrade to `>= 1.3.1`) |

## Reporting a Vulnerability

Please **do not open public GitHub issues** for security vulnerabilities.

- Report vulnerabilities privately via GitHub Private Vulnerability Reporting on the repository **Security** tab (or direct maintainer contact listed before public release).
- Include reproduction steps, affected version, Python runtime, and proof-of-concept details.
- Initial acknowledgment target: within 72 hours.

## Scope & Honest Security Boundaries

`dw-mcp-guard` enforces deterministic boundary controls inside the Python server/gateway process:
- Secret/PII redaction and injection masking rely on deterministic structural & pattern rules (plus optional host scorer integration), not semantic LLM judges.
- `TaintTracker` maintains per-client provenance in bounded memory across a time window; process restarts reset in-memory taint state.
- `extract_client_ip` / `BoundedThreadingHTTPServer` reject `/0` proxy CIDRs (`0.0.0.0/0`, `::/0`) and fail closed on malformed `X-Forwarded-For` hops, assuming the upstream reverse proxy strips/overwrites client-supplied `X-Forwarded-For` headers reliably.
- Cryptographic TLS and filesystem ACLs (`0600` on token stores) rely on the underlying OS UID and certificate infrastructure.
