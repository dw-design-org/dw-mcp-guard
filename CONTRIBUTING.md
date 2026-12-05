# Contributing to DW MCP Guard

Thank you for helping strengthen **`dw-mcp-guard`**.

> **Security issues**: Never open a public issue or PR for a vulnerability. Follow [SECURITY.md](SECURITY.md) and use GitHub Private Vulnerability Reporting.

---

## Core Engineering Rules

1. **Zero External Dependencies**: `dw_mcp_guard/` must run strictly on the **Python `>= 3.11` standard library** (`python3 -I` compatible). Do not add third-party runtime packages.
2. **Deployment-Neutral Kernel**: Never hardcode site-specific hostnames, paths, operator names, or internal infrastructure verbs inside `dw_mcp_guard/`. Configuration belongs in `GuardPolicy`.
3. **Fail-Closed Defaults**: Boundary checks (`OutputGuard`, `ScopedBearerAuth`, `schema`, `TaintTracker`, `extract_client_ip`) must fail closed on malformed input or invalid permissions.

---

## Local Development Setup

```bash
python3 -m pip install -e .

# Run all automated tests (warnings as errors for SyntaxWarning)
python3 -m compileall -q dw_mcp_guard tests
python3 -W error::SyntaxWarning -m unittest discover -s tests -v

# Verify isolated stdlib import
python3 -I -c "import dw_mcp_guard; print(dw_mcp_guard.__version__)"
```

---

## Documentation & Diagrams

- Keep `README.md` free of raw ` ```mermaid ` fences so PyPI renders cleanly; place Mermaid diagrams inside `docs/*.md` and use dual-theme SVGs in `assets/` for `README.md`.
- Maintain strict consistency between documented behavior and `tests/`.
