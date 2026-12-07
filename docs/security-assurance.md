# Security Assurance & Verification Matrix

This document maps **`dw-mcp-guard`** (`1.3.5`) runtime guarantees directly to its **90 automated stdlib tests** and clarifies exact security boundaries.

> **Back to overview**: [README](../README.md) · **Policy**: [SECURITY.md](../SECURITY.md)

---

## Verified Guarantees Matrix

| Security Domain | Enforcing Module | Automated Verification (`tests/`) |
|---|---|---|
| **Zero external dependencies & deployment neutrality** | `dw_mcp_guard.*` | `test_guard.py::test_version_unique`, `test_library_is_deployment_neutral`, `test_injectable_policy` |
| **OutputGuard secret/PEM/KV/URL redaction & anti-injection** | `dw_mcp_guard.output_guard` | `test_chasse.py`, `test_guard.py::test_structured_content_filtered_recursively_and_fail_closed`, `test_pem_json_nfkc_and_banner_spoof`, `test_v13.py` |
| **Locale isolation & guard banner anti-spoofing** | `dw_mcp_guard.output_guard` | `test_v13.py::test_spoofed_own_masked_message_caught_when_raw`, `test_en_locale_emits_no_french_markers`, `test_strip_outer_banner` |
| **`CaMeL-lite` taint provenance & targeted sink blocking** | `dw_mcp_guard.taint`, `mcp_server.py` | `test_taint.py` (17 tests covering windows, targeted tokens, structured data, optional scorer bands, and excerpts) |
| **Schema validation (`inputSchema` & `outputSchema` `oneOf` HITL)** | `dw_mcp_guard.schema`, `mcp_server.py` | `test_protocol.py::test_validate_core_keywords`, `test_check_schema_fail_closed`, `test_output_schema_published_and_enforced`, `test_v13.py::test_unknown_keywords_error_by_default_ignore_when_enabled` |
| **Token store `0600`, symlink refusal, soft rotation & rate limits** | `dw_mcp_guard.auth` | `test_guard.py::test_token_file_permissions_and_symlink_refused`, `test_rate_limiter_and_circuit_breaker_evict` |
| **Bounded HTTP/TLS 1.2+, slowloris & connection caps** | `dw_mcp_guard.mcp_server` | `test_guard.py::test_tls12_minimum_and_no_plaintext`, `test_connection_cap_503_survives_late_request_body`, `test_slowloris_from_one_host_does_not_starve_others` |
| **Trusted-proxy `/0` rejection & `X-Forwarded-For` fail-closed** | `dw_mcp_guard.mcp_server` | `test_guard.py` + `extract_client_ip` / `parse_trusted_proxies` |
| **Circuit breaker & `policy_refusal` exemption** | `dw_mcp_guard.circuit_breaker` | `test_v13.py::test_policy_refusal_does_not_trip_circuit_breaker_and_guard_events_fire` |
| **Dual-era MCP (`2024-11-05`–`2026-07-28`), SSE progress & cancel** | `dw_mcp_guard.mcp_server` | `test_protocol.py::test_sse_progress_then_result`, `test_closing_the_stream_cancels_the_call`, `test_stdio_order_progress_and_cancel` |
| **End-to-end dual-profile HTTPS + OAuth + HMAC HITL + RSS budget** | `examples/pme_server.py` | `test_blueprint_e2e.py` (4 end-to-end process tests, enforcing a `< 40 MiB` RSS budget; measured `~30 MiB` under Python 3.14) |

---

## Reproducible Local Verification

```bash
# Run all 90 automated stdlib tests under isolated warnings-as-errors check
python3 -W error::SyntaxWarning -m unittest discover -s tests -v

# Verify zero-dependency import under python3 -I (isolated mode)
python3 -I -c "import dw_mcp_guard; print(dw_mcp_guard.__version__)"
```

> [!NOTE]
> **Explicit Boundary**: Passing automated tests and PyPI Trusted Publishing provenance attestations confirm expected behavior across tested cases and CI Python versions (`3.11`–`3.14`). They are **not** a formal third-party security certification. Pattern-based redaction and in-memory `TaintTracker` state carry the heuristic and lifecycle boundaries documented in [SECURITY.md](../SECURITY.md) and [OutputGuard & CaMeL-lite Taint](output-guard-and-taint.md).
