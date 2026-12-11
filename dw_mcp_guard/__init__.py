"""Zero-Trust guard middleware and MCP server toolkit (stdlib-only)."""

__version__ = "1.3.6"

from dw_mcp_guard.auth import ClientIdentity, ScopedBearerAuth, SlidingWindowRateLimiter, rotate_client_entry
from dw_mcp_guard.circuit_breaker import CircuitBreaker
from dw_mcp_guard.hitl import (
    DenyAllHitlAdapter,
    HitlAdapter,
    HitlReceipt,
    HitlRequest,
    WebhookHitlAdapter,
    sign_payload,
    verify_signature,
)
from dw_mcp_guard.mcp_server import (
    MODERN_PROTOCOLS,
    SUPPORTED_PROTOCOLS,
    BoundedThreadingHTTPServer,
    GuardEvent,
    GuardedMcpApp,
    StreamChannel,
    ToolContext,
    ToolDef,
    ToolOutcome,
    build_tls_context,
    create_http_servers,
    extract_client_ip,
    parse_trusted_proxies,
    serve_http,
    serve_stdio,
)
from dw_mcp_guard.oauth import ChainedVerifier, IntrospectionVerifier, ProtectedResourceMetadata
from dw_mcp_guard.schema import SchemaError, check_schema, validate
from dw_mcp_guard.output_guard import (
    BANNER_END,
    BANNER_END_EN,
    BANNER_TOP,
    BANNER_TOP_EN,
    MASK,
    MASK_EN,
    GuardFailureError,
    GuardResult,
    OutputGuard,
    strip_outer_banner,
)
from dw_mcp_guard.policy import DEFAULT_POLICY, MESSAGES_EN, MESSAGES_FR, GuardPolicy
from dw_mcp_guard.taint import TaintSource, TaintState, TaintTracker
from dw_mcp_guard.telemetry import GuardTelemetry

__all__ = [
    "__version__",
    "BANNER_END",
    "BANNER_END_EN",
    "BANNER_TOP",
    "BANNER_TOP_EN",
    "BoundedThreadingHTTPServer",
    "CircuitBreaker",
    "DEFAULT_POLICY",
    "ClientIdentity",
    "DenyAllHitlAdapter",
    "GuardEvent",
    "GuardFailureError",
    "GuardPolicy",
    "GuardResult",
    "GuardTelemetry",
    "GuardedMcpApp",
    "HitlAdapter",
    "HitlReceipt",
    "HitlRequest",
    "MASK",
    "MASK_EN",
    "OutputGuard",
    "ScopedBearerAuth",
    "SlidingWindowRateLimiter",
    "ToolDef",
    "ToolOutcome",
    "WebhookHitlAdapter",
    "MESSAGES_EN",
    "MESSAGES_FR",
    "rotate_client_entry",
    "ChainedVerifier",
    "IntrospectionVerifier",
    "MODERN_PROTOCOLS",
    "ProtectedResourceMetadata",
    "SUPPORTED_PROTOCOLS",
    "SchemaError",
    "StreamChannel",
    "TaintSource",
    "TaintState",
    "TaintTracker",
    "ToolContext",
    "build_tls_context",
    "check_schema",
    "create_http_servers",
    "extract_client_ip",
    "parse_trusted_proxies",
    "serve_http",
    "serve_stdio",
    "strip_outer_banner",
    "validate",
    "sign_payload",
    "verify_signature",
]
