"""Guarded MCP JSON-RPC 2.0 server supporting stateless Streamable HTTP and stdio."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import math
import select
import socket
import ssl
import sys
import threading
import time
from typing import Any, Callable, Iterable
from urllib.parse import urlparse

from dw_mcp_guard.auth import ClientIdentity, ScopedBearerAuth, SlidingWindowRateLimiter
from dw_mcp_guard.circuit_breaker import CircuitBreaker
from dw_mcp_guard.oauth import WELL_KNOWN, ProtectedResourceMetadata, TokenVerifier
from dw_mcp_guard.output_guard import GuardFailureError, OutputGuard
from dw_mcp_guard.schema import check_schema, validate as validate_schema
from dw_mcp_guard.taint import (
    BLOCK_MODES, DEFAULT_WINDOW_S as DEFAULT_TAINT_WINDOW_S, SUSPICIOUS, UNTRUSTED, TaintState, TaintTracker, tokens,
)
from dw_mcp_guard.telemetry import GuardTelemetry

# Legacy revisions negotiated through ``initialize`` (dual-era server).
SUPPORTED_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
# Stateless revisions: every request carries its version and client capabilities in ``_meta``.
MODERN_PROTOCOLS = ("2026-07-28",)
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CLIENT_CAPS = "io.modelcontextprotocol/clientCapabilities"
META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
ERR_HEADER_MISMATCH = -32020
ERR_MISSING_CLIENT_CAPABILITY = -32021
ERR_UNSUPPORTED_VERSION = -32022
TOOLS_LIST_TTL_MS = 300_000
DISCOVER_TTL_MS = 3_600_000
STATUS_NO_RESPONSE = 499  # internal: request cancelled, nothing must be sent back
MAX_INFLIGHT = 256
PROGRESS_MIN_INTERVAL_S = 0.1
VALIDATION_MODES = ("strict", "log", "off")
SSE_KEEPALIVE_S = 5.0
MAX_HTTP_BODY_BYTES = 65_536
DEFAULT_MAX_CONCURRENCY = 8
DEFAULT_CONN_TIMEOUT_S = 30.0
SLOT_WAIT_S = 10.0


@dataclass(frozen=True)
class ToolOutcome:
    """Raw backend execution outcome prior to OutputGuard sanitization."""

    verb: str
    args_summary: str
    raw_text: str
    exit_code: int
    structured_data: dict[str, Any] | None = None
    hitl_ref: str | None = None
    is_error: bool = False
    policy_refusal: bool = False
    upstream_secrets_redacted: int = 0
    upstream_injections_masked: int = 0
    upstream_truncated: bool = False
    upstream_raw_untrusted: bool = False


@dataclass(frozen=True)
class GuardEvent:
    """Structured event emitted when DW Guard refuses an input or call before/after handler."""

    kind: str
    client_id: str
    tool: str
    transport: str
    reason: str
    target_key: str = ""
    arguments: dict[str, Any] | None = None
    taint_summary: str = ""


@dataclass(frozen=True)
class ToolDef:
    """Registered MCP tool definition with scope authorization."""

    name: str
    description: str
    input_schema: dict[str, Any]
    scopes: frozenset[str]
    handler: Callable[[dict[str, Any], ClientIdentity], ToolOutcome]
    # MCP ToolAnnotations (2025-03-26+) : readOnlyHint, destructiveHint, idempotentHint, openWorldHint, title.
    annotations: dict[str, Any] | None = None
    # Optional per-tool override of GuardPolicy.target_key: args -> (action label, circuit-breaker key).
    target_key: Callable[[dict[str, Any]], tuple[str, str]] | None = None
    # JSON Schema of ``structuredContent.data`` (published as outputSchema, wrapped in the guard envelope).
    output_schema: dict[str, Any] | None = None
    # True: handler(args, identity, ctx: ToolContext) — progress notifications and cooperative cancellation.
    wants_context: bool = False
    # CaMeL-lite: True (or a predicate on args) for calls that request a mutation, even one still subject to
    # human approval. Refused while the client is tainted "suspicious"; ``ctx.taint`` carries the provenance.
    taint_sink: bool | Callable[[dict[str, Any]], bool] = False


class StreamChannel:
    """Transport side of a request: emits notifications on the request's own stream; ``cancelled`` is set
    when the client goes away (HTTP: closed stream) or cancels (stdio: ``notifications/cancelled``)."""

    def __init__(self, emit: Callable[[dict[str, Any]], None] | None = None) -> None:
        self.emit = emit
        self.cancelled = threading.Event()


class ToolContext:
    """Per-call context handed to ``wants_context`` tools."""

    def __init__(self, *, request_id: Any, progress_token: Any, channel: StreamChannel | None,
                 sanitize: Callable[[str], str]) -> None:
        self.request_id = request_id
        self.progress_token = progress_token
        self._channel = channel
        self._sanitize = sanitize
        self.cancelled = channel.cancelled if channel is not None else threading.Event()
        # Provenance of the client's recent untrusted reads (set for taint-sink calls only).
        self.taint: TaintState = TaintState()
        self._last: float | None = None
        self._last_t = 0.0
        self._lock = threading.Lock()

    def is_cancelled(self) -> bool:
        return self.cancelled.is_set()

    def report_progress(self, progress: float, total: float | None = None, message: str | None = None) -> bool:
        """Send ``notifications/progress`` (monotonic, throttled, message filtered). False if not sent."""
        if self._channel is None or self._channel.emit is None or self.progress_token is None or self.is_cancelled():
            return False
        try:
            value = float(progress)
            tot = float(total) if total is not None else None
        except (TypeError, ValueError):
            return False
        if not math.isfinite(value) or (tot is not None and not math.isfinite(tot)):
            return False
        with self._lock:
            now = time.monotonic()
            if self._last is not None and value <= self._last:
                return False
            final = tot is not None and value >= tot
            if not final and self._last is not None and now - self._last_t < PROGRESS_MIN_INTERVAL_S:
                return False
            params: dict[str, Any] = {"progressToken": self.progress_token, "progress": value}
            if tot is not None:
                params["total"] = tot
            if message:
                params["message"] = self._sanitize(str(message))[:200]
            try:
                self._channel.emit({"jsonrpc": "2.0", "method": "notifications/progress", "params": params})
            except OSError:
                self.cancelled.set()
                return False
            self._last, self._last_t = value, now
            return True


def _envelope_schema(data_schema: dict[str, Any]) -> dict[str, Any]:
    common_props: dict[str, Any] = {
        "verb": {"type": "string"},
        "duration_ms": {"type": "integer"},
        "truncated": {"type": "boolean"},
        "guard": {"type": "object"},
    }
    executed_branch: dict[str, Any] = {
        "type": "object",
        "properties": {
            **common_props,
            "ok": {"const": True},
            "executed": {"const": True},
            "status": {"const": "executed"},
            "hitl_ref": {"type": "null"},
            "message": {"type": ["string", "null"]},
            "data": data_schema,
        },
        "required": ["ok", "executed", "status", "verb", "data"],
    }
    hitl_branch: dict[str, Any] = {
        "type": "object",
        "properties": {
            **common_props,
            "ok": {"const": False},
            "executed": {"const": False},
            "status": {"const": "approval_required"},
            "hitl_ref": {"type": "string", "minLength": 1},
            "message": {"type": "string"},
            "data": {"type": "object"},
        },
        "required": ["ok", "executed", "status", "verb", "hitl_ref", "data"],
    }
    out: dict[str, Any] = {"type": "object", "oneOf": [executed_branch, hitl_branch]}
    for defs_kw in ("$defs", "definitions"):
        if isinstance(data_schema.get(defs_kw), dict):
            out[defs_kw] = data_schema[defs_kw]
    return out


def _jsonrpc_ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_err(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _request_meta(payload: Any) -> dict[str, Any]:
    params = payload.get("params") if isinstance(payload, dict) else None
    meta = params.get("_meta") if isinstance(params, dict) else None
    return meta if isinstance(meta, dict) else {}


def is_modern_request(payload: Any) -> bool:
    return META_VERSION in _request_meta(payload)


class GuardedMcpApp:
    """Coordinates RBAC scopes, circuit breaker, OutputGuard, telemetry, and MCP JSON-RPC."""

    def __init__(
        self,
        *,
        server_name: str = "dw-mcp-guard",
        server_version: str | None = None,
        tools: list[ToolDef] | None = None,
        output_guard: OutputGuard | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        telemetry: GuardTelemetry | None = None,
        route_scopes: dict[str, str] | None = None,
        input_validation: str = "strict",
        output_validation: str = "strict",
        instructions: str | None = None,
        taint_window_s: float | None = DEFAULT_TAINT_WINDOW_S,
        injection_scorer: Callable[[str, str], float | None] | None = None,
        injection_threshold: float = 0.5,
        taint_block: str = "targeted",
        injection_warn_threshold: float | None = None,
        taint_suspicious_window_s: float | None = None,
        on_guard_event: Callable[[GuardEvent], None] | None = None,
        schema_unknown_keywords: str = "error",
        emit_empty_structured: bool = True,
    ) -> None:
        """``taint_window_s``: CaMeL-lite window (None disables taint tracking); ``taint_suspicious_window_s``
        (default: same) keeps suspicious values longer than plain provenance.
        ``injection_scorer(verb, raw_text)``: optional classifier for raw-verb outputs, returning a score in
        [0, 1] or None when unavailable (fail-open: the regex screening still applies). A score at or above
        ``injection_threshold`` adds a warning to the output and taints the client "suspicious". The scorer may
        return ``(score, excerpt)``: the excerpt's values are then followed (otherwise the whole text is).
        ``injection_warn_threshold`` (default: same as ``injection_threshold``): score from which the agent also
        sees the warning; between the two, the taint is silent (provenance + targeted block only), which keeps
        recurring benign lines from turning into false alarms relayed to the operator.
        ``taint_block``: "targeted" (refuse a sink only if its action/target appears in the suspicious text)
        or "any" (refuse every sink while the client is suspicious)."""
        if input_validation not in VALIDATION_MODES or output_validation not in VALIDATION_MODES:
            raise ValueError(f"validation mode must be one of {VALIDATION_MODES}")
        self.input_validation = input_validation
        self.output_validation = output_validation
        self.instructions = instructions
        self.on_guard_event = on_guard_event
        self.schema_unknown_keywords = schema_unknown_keywords
        self.emit_empty_structured = bool(emit_empty_structured)
        self._inflight: dict[tuple[str, str, str], ToolContext] = {}
        self._inflight_lock = threading.Lock()
        for t in tools or []:
            if input_validation != "off":
                check_schema(t.input_schema, where=f"{t.name}.inputSchema", unknown_keywords=schema_unknown_keywords)
            if t.output_schema is not None:
                check_schema(t.output_schema, where=f"{t.name}.outputSchema", unknown_keywords=schema_unknown_keywords)
        self.server_name = server_name
        if server_version is None:
            from dw_mcp_guard import __version__ as server_version
        self.server_version = server_version
        self.tools: dict[str, ToolDef] = {t.name: t for t in (tools or [])}
        self.output_guard = output_guard or OutputGuard()
        self.circuit_breaker = circuit_breaker or CircuitBreaker()
        self.telemetry = telemetry or GuardTelemetry(server_name=server_name)
        self.route_scopes = dict(route_scopes) if route_scopes is not None else {"/mcp/ro": "ro"}
        self.taint = (TaintTracker(taint_window_s, suspicious_window_s=taint_suspicious_window_s)
                      if taint_window_s else None)
        if not 0.0 < float(injection_threshold) <= 1.0:
            raise ValueError("injection_threshold must be in (0, 1]")
        if taint_block not in BLOCK_MODES:
            raise ValueError(f"taint_block must be one of {BLOCK_MODES}")
        self.taint_block = taint_block
        self.injection_scorer = injection_scorer
        self.injection_threshold = float(injection_threshold)
        warn = self.injection_threshold if injection_warn_threshold is None else float(injection_warn_threshold)
        if not self.injection_threshold <= warn <= 1.0:
            raise ValueError("injection_warn_threshold must be in [injection_threshold, 1]")
        self.injection_warn_threshold = warn

    @property
    def policy(self):  # noqa: ANN201 - GuardPolicy of the configured OutputGuard
        return self.output_guard.policy

    def _emit_guard_event(self, event: GuardEvent) -> None:
        if self.on_guard_event is None:
            return
        try:
            self.on_guard_event(event)
        except Exception:  # noqa: BLE001 — telemetry/audit hook failure must never weaken fail-closed refusal
            pass

    def server_info(self) -> dict[str, str]:
        return {"name": self.server_name, "version": self.server_version}

    def wants_stream(self, payload: Any) -> bool:
        """True for a tools/call on a context-aware tool that asked for progress (SSE response worthwhile)."""
        if not isinstance(payload, dict) or payload.get("method") != "tools/call":
            return False
        params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
        tool = self.tools.get(str(params.get("name") or ""))
        return bool(tool and tool.wants_context and "progressToken" in _request_meta(payload))

    def cancel(self, client_id: str, transport: str, request_id: Any) -> bool:
        """Cooperative cancellation of an in-flight tools/call (ignored if unknown or finished)."""
        key = (client_id, transport, json.dumps(request_id, sort_keys=True, default=str))
        with self._inflight_lock:
            ctx = self._inflight.get(key)
        if ctx is None:
            return False
        ctx.cancelled.set()
        return True

    def handle_jsonrpc(
        self,
        payload: Any,
        *,
        identity: ClientIdentity,
        route_scope: str,
        transport: str,
        response_mode_override: str | None = None,
        channel: StreamChannel | None = None,
    ) -> tuple[int, dict[str, Any] | None]:
        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
            return 400, _jsonrpc_err(None, -32600, "Invalid JSON-RPC 2.0 request")

        method = payload.get("method")
        req_id = payload.get("id")
        params = payload.get("params") if isinstance(payload.get("params"), dict) else {}

        if not isinstance(method, str):
            return 400, _jsonrpc_err(req_id, -32600, "Missing method")

        meta = _request_meta(payload)
        modern = META_VERSION in meta
        if modern:
            requested = meta.get(META_VERSION)
            if not isinstance(requested, str) or requested not in MODERN_PROTOCOLS:
                return 400, _jsonrpc_err(req_id, ERR_UNSUPPORTED_VERSION, "Unsupported protocol version", {
                    "supported": list(MODERN_PROTOCOLS + SUPPORTED_PROTOCOLS),
                    "requested": str(requested)[:32],
                })
            if not isinstance(meta.get(META_CLIENT_CAPS), dict):
                return 400, _jsonrpc_err(req_id, -32602, f"Missing _meta[{META_CLIENT_CAPS!r}]")

        if method.startswith("notifications/"):
            if method == "notifications/cancelled":
                self.cancel(identity.client_id, transport, params.get("requestId"))
            return 202, None

        # JSON-RPC: a message without an id is a notification, never answered. MCP requests MUST carry a
        # string or integer id: refuse instead of running a tool whose result nobody can receive.
        if isinstance(req_id, bool) or not isinstance(req_id, (str, int)):
            return 400, _jsonrpc_err(None, -32600, "Invalid Request: id (string or integer) required")

        try:
            status, resp = self._dispatch(method, req_id, params, modern=modern, identity=identity,
                                          route_scope=route_scope, transport=transport,
                                          response_mode_override=response_mode_override, channel=channel)
        except Exception:  # noqa: BLE001 — last-resort net: one bad request must never kill the transport
            self.telemetry.record_guard_event(identity.client_id, "internal_error")
            self.telemetry.log_refusal(client_id=identity.client_id, transport=transport,
                                       reason=f"internal_error {method[:64]}")
            return 500, _jsonrpc_err(req_id, -32603, "Internal error")
        if modern and resp is not None and isinstance(resp.get("result"), dict):
            result = resp["result"]
            result.setdefault("resultType", "complete")
            result_meta = result.setdefault("_meta", {})
            if isinstance(result_meta, dict):
                result_meta[META_SERVER_INFO] = self.server_info()
        return status, resp

    def _dispatch(self, method: str, req_id: Any, params: dict[str, Any], *, modern: bool,
                  identity: ClientIdentity, route_scope: str, transport: str,
                  response_mode_override: str | None, channel: StreamChannel | None) -> tuple[int, dict[str, Any] | None]:
        if method == "server/discover":
            result: dict[str, Any] = {
                "supportedVersions": list(MODERN_PROTOCOLS),
                "capabilities": {"tools": {}},
                "ttlMs": DISCOVER_TTL_MS,
                "cacheScope": "public",
                "resultType": "complete",
                "_meta": {META_SERVER_INFO: self.server_info()},
            }
            if self.instructions:
                result["instructions"] = self.instructions
            return 200, _jsonrpc_ok(req_id, result)

        if method == "initialize" and not modern:
            req_proto = str(params.get("protocolVersion") or SUPPORTED_PROTOCOLS[0])
            proto = req_proto if req_proto in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
            init_res: dict[str, Any] = {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": self.server_info(),
            }
            if self.instructions:
                init_res["instructions"] = self.instructions
            return 200, _jsonrpc_ok(req_id, init_res)

        if method == "ping" and not modern:
            return 200, _jsonrpc_ok(req_id, {})

        if method == "tools/list":
            structured = identity.response_mode != "text-only"
            visible = []
            for t in self.tools.values():
                if route_scope not in t.scopes or not (identity.scopes & t.scopes):
                    continue
                entry: dict[str, Any] = {"name": t.name, "description": t.description, "inputSchema": t.input_schema}
                if t.output_schema is not None and structured:
                    entry["outputSchema"] = _envelope_schema(t.output_schema)
                if t.annotations:
                    entry["annotations"] = dict(t.annotations)
                visible.append(entry)
            result = {"tools": visible}
            if modern:
                # The list depends on the presented credentials (scopes): never shared between principals.
                result.update({"ttlMs": TOOLS_LIST_TTL_MS, "cacheScope": "private"})
            return 200, _jsonrpc_ok(req_id, result)

        if method == "tools/call":
            resp = self._handle_tool_call(
                req_id,
                params,
                identity=identity,
                route_scope=route_scope,
                transport=transport,
                response_mode_override=response_mode_override,
                channel=channel,
            )
            if resp is None:
                return STATUS_NO_RESPONSE, None
            return 200, resp

        if modern and method == "initialize":
            return 400, _jsonrpc_err(req_id, ERR_UNSUPPORTED_VERSION, "initialize is not part of this protocol revision", {
                "supported": list(MODERN_PROTOCOLS + SUPPORTED_PROTOCOLS), "requested": MODERN_PROTOCOLS[0],
            })
        return (404 if modern else 200), _jsonrpc_err(req_id, -32601, f"Method not found: {method[:64]}")

    def _handle_tool_call(
        self,
        req_id: Any,
        params: dict[str, Any],
        *,
        identity: ClientIdentity,
        route_scope: str,
        transport: str,
        response_mode_override: str | None,
        channel: StreamChannel | None = None,
    ) -> dict[str, Any] | None:
        tool_name = str(params.get("name") or "").strip()
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return _jsonrpc_err(req_id, -32602, "Tool arguments must be a JSON object")

        tool = self.tools.get(tool_name)
        if tool is None or route_scope not in tool.scopes or route_scope not in identity.scopes:
            self.telemetry.record_guard_event(identity.client_id, "scope_denied")
            self.telemetry.log_refusal(client_id=identity.client_id, transport=transport, reason=f"tool={tool_name}")
            return _jsonrpc_err(req_id, -32602, self.policy.message("unknown_tool", tool=tool_name[:64]))

        action_label, cb_key = (tool.target_key or self.policy.target_key)(args)
        # "Traefik", "TRAEFIK" and " traefik " are the same target: an agent varying the spelling
        # must not get a fresh retry budget from the circuit breaker.
        cb_key = ":".join(" ".join(part.split()) for part in str(cb_key).casefold().split(":")).strip(":")

        if self.input_validation != "off":
            violations = validate_schema(args, tool.input_schema)
            if violations:
                self.telemetry.record_guard_event(identity.client_id, "input_schema_violation")
                if self.input_validation != "strict":
                    # Log mode: the call goes through, but say what strict would have refused, so
                    # the switch to strict can be decided from the journal and not from a counter.
                    self.telemetry.log_guard_event(
                        client_id=identity.client_id, transport=transport, kind="input_schema_violation",
                        detail=f"outil={tool_name[:64]} mode={self.input_validation} " + "; ".join(
                            self.output_guard.clean(v)[:120] for v in violations[:3]))
                if self.input_validation == "strict":
                    # Tool execution error (isError) rather than a protocol error, so the agent can self-correct.
                    self.circuit_breaker.record_failure(identity.client_id, tool_name, cb_key)
                    self.telemetry.record_call(client_id=identity.client_id, tool=tool_name,
                                               action=action_label or "?", status="invalid_input", duration_s=0.0)
                    self.telemetry.log_refusal(client_id=identity.client_id, transport=transport,
                                               reason=f"invalid_input {tool_name}")
                    details = "; ".join(self.output_guard.clean(v)[:120] for v in violations)
                    self._emit_guard_event(GuardEvent(
                        kind="invalid_input", client_id=identity.client_id, tool=tool_name, transport=transport,
                        reason=details, target_key=cb_key, arguments=args,
                    ))
                    return _jsonrpc_ok(req_id, self._format_result(
                        identity=identity, response_mode_override=response_mode_override,
                        text=self.policy.message("invalid_input", tool=tool_name, details=details),
                        is_error=True, verb=tool_name, duration_ms=0, truncated=False, secrets_redacted=0,
                        injections_masked=0, raw_untrusted=False, hitl_ref=None, data=None, tool=tool,
                    ))
        if self.circuit_breaker.is_open(identity.client_id, tool_name, cb_key):
            self.telemetry.record_guard_event(identity.client_id, "circuit_open")
            self.telemetry.record_call(
                client_id=identity.client_id,
                tool=tool_name,
                action=action_label or "?",
                status="circuit_open",
                duration_s=0.0,
            )
            self.telemetry.log_refusal(
                client_id=identity.client_id,
                transport=transport,
                reason=f"circuit_open {tool_name}:{cb_key}",
            )
            self._emit_guard_event(GuardEvent(
                kind="circuit_open", client_id=identity.client_id, tool=tool_name, transport=transport,
                reason="circuit_open", target_key=cb_key, arguments=args,
            ))
            msg = self.policy.message("circuit_open")
            return _jsonrpc_ok(req_id, self._format_result(
                identity=identity,
                response_mode_override=response_mode_override,
                text=msg,
                is_error=True,
                verb=tool_name,
                duration_ms=0,
                truncated=False,
                secrets_redacted=0,
                injections_masked=0,
                raw_untrusted=False,
                hitl_ref=None,
                data=None,
            ))

        sink = bool(tool.taint_sink(args)) if callable(tool.taint_sink) else bool(tool.taint_sink)
        taint = self.taint.state(identity.client_id) if (sink and self.taint is not None) else TaintState()
        blockers = ()
        if sink and taint.level == SUSPICIOUS:
            wanted = tokens(f"{action_label} {cb_key.partition(':')[2]}")
            blockers = taint.blocking(wanted, self.taint_block)
        if blockers:
            self.telemetry.record_guard_event(identity.client_id, "taint_blocked")
            self.telemetry.record_call(client_id=identity.client_id, tool=tool_name, action=action_label or "?",
                                       status="taint_blocked", duration_s=0.0)
            target_desc = cb_key or action_label or "?"
            self.telemetry.log_refusal(client_id=identity.client_id, transport=transport,
                                       reason=f"taint {tool_name}:{target_desc} {taint.summary()}")
            self._emit_guard_event(GuardEvent(
                kind="taint_blocked", client_id=identity.client_id, tool=tool_name, transport=transport,
                reason="taint_blocked", target_key=cb_key, arguments=args, taint_summary=taint.summary(),
            ))
            details = ", ".join(dict.fromkeys(b.label(locale=self.policy.locale) for b in blockers))
            return _jsonrpc_ok(req_id, self._format_result(
                identity=identity, response_mode_override=response_mode_override,
                text=self.policy.message("taint_blocked", details=details), is_error=True, verb=tool_name,
                duration_ms=0, truncated=False, secrets_redacted=0, injections_masked=0, raw_untrusted=False,
                hitl_ref=None, data=None, tool=tool,
            ))
        if sink and not taint.is_clean:
            self.telemetry.record_guard_event(identity.client_id, "taint_marked")

        ctx: ToolContext | None = None
        inflight_key: tuple[str, str, str] | None = None
        if tool.wants_context:
            meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
            token = meta.get("progressToken")
            ctx = ToolContext(
                request_id=req_id,
                progress_token=token if isinstance(token, (str, int)) and not isinstance(token, bool) else None,
                channel=channel,
                sanitize=lambda m: self.output_guard.sanitize_data(tool_name, {"m": m})[0]["m"],
            )
            ctx.taint = taint
            if req_id is not None:
                inflight_key = (identity.client_id, transport, json.dumps(req_id, sort_keys=True, default=str))
                with self._inflight_lock:
                    if len(self._inflight) < MAX_INFLIGHT:
                        self._inflight[inflight_key] = ctx
                    else:
                        inflight_key = None

        t0 = time.monotonic()
        try:
            outcome = tool.handler(args, identity, ctx) if tool.wants_context else tool.handler(args, identity)
        except Exception:  # noqa: BLE001
            dur_s = time.monotonic() - t0
            self.circuit_breaker.record_failure(identity.client_id, tool_name, cb_key)
            self.telemetry.record_call(
                client_id=identity.client_id,
                tool=tool_name,
                action=action_label or "?",
                status="handler_error",
                duration_s=dur_s,
            )
            self.telemetry.log_refusal(client_id=identity.client_id, transport=transport, reason=f"error {tool_name}")
            return _jsonrpc_ok(req_id, self._format_result(
                identity=identity,
                response_mode_override=response_mode_override,
                text=self.policy.message("handler_error"),
                is_error=True,
                verb=tool_name,
                duration_ms=int(dur_s * 1000),
                truncated=False,
                secrets_redacted=0,
                injections_masked=0,
                raw_untrusted=False,
                hitl_ref=None,
                data=None,
            ))

        finally:
            if inflight_key is not None:
                with self._inflight_lock:
                    self._inflight.pop(inflight_key, None)

        dur_s = time.monotonic() - t0
        dur_ms = int(dur_s * 1000)
        if ctx is not None and ctx.is_cancelled():
            # The requester went away / cancelled: stop here, send nothing more for this request.
            self.telemetry.record_call(client_id=identity.client_id, tool=tool_name,
                                       action=action_label or outcome.verb, status="cancelled", duration_s=dur_s)
            self.telemetry.log_refusal(client_id=identity.client_id, transport=transport, reason=f"cancelled {tool_name}")
            return None

        try:
            guarded = self.output_guard.filter_text(outcome.verb, outcome.raw_text)
            # structuredContent.data carries backend strings too: same fail-closed filter, recursively.
            data_samples: list[str] = []
            if outcome.structured_data is None:
                safe_data, data_secrets, data_masked = None, 0, 0
            elif outcome.structured_data == {}:
                safe_data, data_secrets, data_masked = {}, 0, 0
            else:
                safe_data, data_secrets, data_masked = self.output_guard.sanitize_data(
                    outcome.verb, outcome.structured_data, data_samples)
        except GuardFailureError:
            self.circuit_breaker.record_failure(identity.client_id, tool_name, cb_key)
            self.telemetry.record_guard_event(identity.client_id, "guard_failure")
            self.telemetry.record_call(
                client_id=identity.client_id,
                tool=tool_name,
                action=action_label or outcome.verb,
                status="guard_failure",
                duration_s=dur_s,
            )
            self.telemetry.log_call(
                verb=outcome.verb,
                client_id=identity.client_id,
                transport=transport,
                args_summary=outcome.args_summary,
                rc=1,
                duration_ms=dur_ms,
                input_bytes=len(outcome.raw_text.encode("utf-8", errors="replace")),
                output_bytes=0,
                masked_lines=0,
                secrets_redacted=0,
                truncated=False,
            )
            return _jsonrpc_ok(req_id, self._format_result(
                identity=identity,
                response_mode_override=response_mode_override,
                text=self.policy.message("guard_failure"),
                is_error=True,
                verb=outcome.verb,
                duration_ms=dur_ms,
                truncated=False,
                secrets_redacted=0,
                injections_masked=0,
                raw_untrusted=False,
                hitl_ref=None,
                data=None,
            ))

        if (tool.output_schema is not None and self.output_validation != "off" and not outcome.is_error
                and outcome.hitl_ref is None and outcome.exit_code == 0):
            out_violations = validate_schema(safe_data if safe_data is not None else {}, tool.output_schema)
            if out_violations:
                self.telemetry.record_guard_event(identity.client_id, "output_schema_violation")
                if self.output_validation == "strict":
                    self.circuit_breaker.record_failure(identity.client_id, tool_name, cb_key)
                    self.telemetry.record_call(client_id=identity.client_id, tool=tool_name,
                                               action=action_label or outcome.verb, status="invalid_output",
                                               duration_s=dur_s)
                    self._emit_guard_event(GuardEvent(
                        kind="invalid_output", client_id=identity.client_id, tool=tool_name, transport=transport,
                        reason="; ".join(out_violations[:3]), target_key=cb_key, arguments=args,
                    ))
                    return _jsonrpc_ok(req_id, self._format_result(
                        identity=identity, response_mode_override=response_mode_override,
                        text=self.policy.message("invalid_output", tool=tool_name), is_error=True,
                        verb=outcome.verb, duration_ms=dur_ms, truncated=False, secrets_redacted=0,
                        injections_masked=0, raw_untrusted=False, hitl_ref=None, data=None, tool=tool,
                    ))

        failed = outcome.is_error or outcome.exit_code != 0 or bool(
            self.policy.error_prefixes and outcome.raw_text.lstrip().startswith(self.policy.error_prefixes)
        )
        if not outcome.policy_refusal:
            if failed:
                self.circuit_breaker.record_failure(identity.client_id, tool_name, cb_key)
            else:
                self.circuit_breaker.record_success(identity.client_id, tool_name, cb_key)

        secrets_total = guarded.secrets_redacted + data_secrets + max(0, int(outcome.upstream_secrets_redacted))
        masked_total = guarded.masked_lines + data_masked + max(0, int(outcome.upstream_injections_masked))
        truncated_total = guarded.truncated or bool(outcome.upstream_truncated)
        effective_raw = guarded.raw_untrusted or bool(outcome.upstream_raw_untrusted)
        text_out = guarded.text
        # What was read, for the provenance label: the call's target, else the backend's first argument.
        read_target = cb_key.partition(":")[2] or (outcome.args_summary or "").split(" ", 1)[0]
        if effective_raw and self.injection_scorer is not None and outcome.raw_text.strip():
            score, excerpt = self._score(outcome.verb, outcome.raw_text)
            if score is None:
                # Classifier absent, slow or broken: only the regexes protected this output. Count it, or the
                # main defence can vanish without anyone noticing (seen in production: classifier socket unreadable).
                self.telemetry.record_guard_event(identity.client_id, "injection_unscored")
            elif score >= self.injection_threshold:
                self.telemetry.record_guard_event(identity.client_id, "injection_scored")
                if score >= self.injection_warn_threshold:
                    text_out = f"{self.policy.message('injection_suspected')}\n{text_out}"
                if self.taint is not None:
                    self.taint.record(identity.client_id, outcome.verb, SUSPICIOUS, "score_suspect",
                                      tokens(excerpt if excerpt is not None else outcome.raw_text), read_target)
        if self.taint is not None:
            if masked_total:
                sample_src = "\n".join((*guarded.masked_samples, *data_samples))
                vals = tokens(sample_src) if sample_src.strip() else tokens(outcome.raw_text)
                self.taint.record(identity.client_id, outcome.verb, SUSPICIOUS, "injection_masquee", vals, read_target)
            elif effective_raw:
                self.taint.record(identity.client_id, outcome.verb, UNTRUSTED, "lecture_externe", target=read_target)
        if secrets_total:
            self.telemetry.record_guard_event(identity.client_id, "secret_redacted", secrets_total)
        if masked_total:
            self.telemetry.record_guard_event(identity.client_id, "injection_masked", masked_total)
        if truncated_total:
            self.telemetry.record_guard_event(identity.client_id, "truncated")

        status = "error" if failed else "ok"
        self.telemetry.record_call(
            client_id=identity.client_id,
            tool=tool_name,
            action=action_label or outcome.verb,
            status=status,
            duration_s=dur_s,
        )
        self.telemetry.log_call(
            verb=outcome.verb,
            client_id=identity.client_id,
            transport=transport,
            args_summary=outcome.args_summary,
            rc=outcome.exit_code,
            duration_ms=dur_ms,
            input_bytes=guarded.input_bytes,
            output_bytes=guarded.output_bytes,
            masked_lines=masked_total,
            secrets_redacted=secrets_total,
            truncated=truncated_total,
        )

        return _jsonrpc_ok(req_id, self._format_result(
            identity=identity,
            response_mode_override=response_mode_override,
            text=text_out,
            is_error=outcome.is_error,
            verb=outcome.verb,
            duration_ms=dur_ms,
            truncated=truncated_total,
            secrets_redacted=secrets_total,
            injections_masked=masked_total,
            raw_untrusted=effective_raw,
            hitl_ref=outcome.hitl_ref,
            data=safe_data,
            tool=tool,
        ))

    def _score(self, verb: str, raw_text: str) -> tuple[float | None, str | None]:
        try:
            res = self.injection_scorer(verb, raw_text)  # type: ignore[misc]
            excerpt = None
            if isinstance(res, tuple):
                res, excerpt = res
                excerpt = None if excerpt is None else str(excerpt)[:4000]
            if res is None:
                return None, None
            score = float(res)
            return (score, excerpt) if math.isfinite(score) else (None, None)
        except Exception:  # noqa: BLE001 — a broken classifier must never break the call (regexes still apply)
            return None, None

    def _format_result(
        self,
        *,
        identity: ClientIdentity,
        response_mode_override: str | None,
        text: str,
        is_error: bool,
        verb: str,
        duration_ms: int,
        truncated: bool,
        secrets_redacted: int,
        injections_masked: int,
        raw_untrusted: bool,
        hitl_ref: str | None,
        data: dict[str, Any] | None,
        tool: ToolDef | None = None,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {
            "content": [{"type": "text", "text": text}],
            "isError": is_error,
        }
        # Client profile text-only takes precedence so small local LLMs never receive extra JSON tokens.
        mode = "text-only" if identity.response_mode == "text-only" else (response_mode_override or identity.response_mode)
        if mode == "text-only":
            return result

        # Errors never emit structuredContent when outputSchema is set or empty structured suppression is enabled.
        if is_error and (not self.emit_empty_structured or (tool is not None and tool.output_schema is not None)):
            return result
        # Text-only backends (data is None) emit no fake structuredContent:{} when emit_empty_structured is False.
        if not self.emit_empty_structured and data is None and hitl_ref is None:
            return result

        if hitl_ref is not None and not is_error:
            ok_val = False
            executed = False
            status_label = "approval_required"
            msg_val: str | None = text.strip()
        elif is_error:
            ok_val = False
            executed = False
            status_label = "error"
            msg_val = text.strip()
        else:
            ok_val = True
            executed = True
            status_label = "executed"
            msg_val = None

        envelope: dict[str, Any] = {
            "ok": ok_val,
            "executed": executed,
            "status": status_label,
            "verb": verb,
            "duration_ms": duration_ms,
            "truncated": truncated,
            "guard": {
                "secrets_redacted": secrets_redacted,
                "injections_masked": injections_masked,
                "raw_untrusted": raw_untrusted,
            },
            "hitl_ref": hitl_ref,
            "data": data if data is not None else {},
        }
        if msg_val is not None:
            envelope["message"] = msg_val
        result["structuredContent"] = envelope
        return result


LISTEN_BACKLOG = 128
# Raw TCP connections (pre-authentication). The per-IP cap stops one host holding every slot with idle sockets
# (slowloris); behind a reverse proxy every client shares the proxy address: raise or disable it there.
DEFAULT_MAX_CONNECTIONS = 64
DEFAULT_MAX_CONNECTIONS_PER_IP = 16
# A rejected socket is half-closed, then drained until the client's FIN (bounded in time, bytes and threads): closing
# it with request bytes unread, or before the client finished writing, makes the kernel answer RST and the client gets
# EPIPE/ECONNRESET instead of reading the 503.
REJECT_LINGER_S = 2.0
REJECT_DRAIN_BYTES = MAX_HTTP_BODY_BYTES + 16_384
MAX_REJECT_LINGERERS = 64
_BUSY_RESPONSE = (b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 2\r\nContent-Type: application/json\r\n"
                  b"Content-Length: 24\r\nConnection: close\r\n\r\n{\"error\": \"Server busy\"}")


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    # socketserver defaults to listen(5): a burst of clients overflows the accept queue while handler threads hold
    # the GIL, and some clients get a TCP reset instead of a clean 503 (measured: 16-22 overflows per 30-call burst).
    request_queue_size = LISTEN_BACKLOG


class BoundedThreadingHTTPServer(_ReusableThreadingHTTPServer):
    """Threading server with non-blocking connection cap, post-auth execution slots and optional TLS."""

    def __init__(
        self,
        addr: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        *,
        max_concurrency: int,
        ssl_context: ssl.SSLContext | None,
        on_reject: Callable[[str], None] | None = None,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        max_connections_per_ip: int | None = DEFAULT_MAX_CONNECTIONS_PER_IP,
        trusted_proxies: Iterable[str] = (),
    ) -> None:
        self._exec_slots = threading.BoundedSemaphore(max(1, max_concurrency))
        self._conn_slots = threading.BoundedSemaphore(max(16, max_connections, max_concurrency * 4))
        self._per_ip_limit = max(1, int(max_connections_per_ip)) if max_connections_per_ip else None
        self._trusted_nets = parse_trusted_proxies(trusted_proxies)
        self._per_ip: dict[str, int] = {}
        self._per_ip_lock = threading.Lock()
        self.ssl_context = ssl_context
        self._on_reject = on_reject
        self._lingerers = threading.BoundedSemaphore(MAX_REJECT_LINGERERS)
        super().__init__(addr, handler)

    def get_request(self) -> tuple[socket.socket, Any]:
        sock, addr = super().get_request()
        if sock.family in (socket.AF_INET, socket.AF_INET6):
            # Responses are written as headers then body: with Nagle on, a keep-alive client's delayed ACK
            # held the body back ~40 ms per response (measured on DW Core, 2026-12-11).
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        if self.ssl_context is not None:
            # Handshake runs later in the worker thread, so a slow client never blocks accept().
            sock = self.ssl_context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, addr

    def _reject(self, request: Any, kind: str) -> None:
        if self._on_reject is not None:
            self._on_reject(kind)
        # Plain HTTP: tell the client to retry (a TLS socket cannot carry bytes before its handshake). The answer and
        # the drain run off the accept() loop; past MAX_REJECT_LINGERERS the socket is closed at once, as before.
        if isinstance(request, ssl.SSLSocket) or not self._lingerers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            threading.Thread(target=self._busy_and_linger, args=(request,), daemon=True).start()
        except Exception:  # noqa: BLE001
            self._lingerers.release()
            self.shutdown_request(request)

    def _busy_and_linger(self, request: socket.socket) -> None:
        try:
            deadline = time.monotonic() + REJECT_LINGER_S
            request.settimeout(0.2)
            request.sendall(_BUSY_RESPONSE)
            request.shutdown(socket.SHUT_WR)
            drained = 0
            while drained < REJECT_DRAIN_BYTES:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                request.settimeout(left)
                chunk = request.recv(16_384)
                if not chunk:
                    break
                drained += len(chunk)
        except OSError:
            pass
        finally:
            try:
                self.close_request(request)
            finally:
                self._lingerers.release()

    def _ip_release(self, ip: str) -> None:
        if self._per_ip_limit is None or _is_trusted_ip(ip, self._trusted_nets):
            return
        with self._per_ip_lock:
            n = self._per_ip.get(ip, 0) - 1
            if n > 0:
                self._per_ip[ip] = n
            else:
                self._per_ip.pop(ip, None)

    def process_request(self, request: Any, client_address: Any) -> None:
        # Never block the accept() loop; raw TCP caps only protect against thread exhaustion / slot hoarding.
        ip = str(client_address[0]) if isinstance(client_address, tuple) and client_address else "?"
        if self._per_ip_limit is not None and not _is_trusted_ip(ip, self._trusted_nets):
            with self._per_ip_lock:
                if self._per_ip.get(ip, 0) >= self._per_ip_limit:
                    self._reject(request, "connection_rejected_ip")
                    return
                self._per_ip[ip] = self._per_ip.get(ip, 0) + 1
        if not self._conn_slots.acquire(blocking=False):
            self._ip_release(ip)
            self._reject(request, "concurrency_rejected")
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_slots.release()
            self._ip_release(ip)
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            if isinstance(request, ssl.SSLSocket):
                request.settimeout(5.0)
                try:
                    request.do_handshake()
                except (OSError, ssl.SSLError):
                    self.shutdown_request(request)
                    return
            super().process_request_thread(request, client_address)
        finally:
            self._conn_slots.release()
            self._ip_release(str(client_address[0]) if isinstance(client_address, tuple) and client_address else "?")

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Never dump tracebacks (could include request fragments) to the journal.
        return


_BoundedThreadingHTTPServer = BoundedThreadingHTTPServer


_TrustedNets = tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]


def _normalize_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = raw.strip()
    if not text or "%" in text:
        return None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    return addr.ipv4_mapped or addr if isinstance(addr, ipaddress.IPv6Address) else addr


def parse_trusted_proxies(entries: Iterable[str] | _TrustedNets) -> _TrustedNets:
    """Parse exact IPs or CIDR ranges (rejecting /0 catch-all networks and invalid entries)."""
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in entries:
        if isinstance(item, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            if item.prefixlen == 0:
                raise ValueError("catch-all proxy network (/0) is forbidden")
            nets.append(item)
            continue
        raw = str(item).strip()
        if not raw:
            continue
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid trusted proxy entry {raw!r}") from exc
        if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None:
            v4_prefix = net.prefixlen - 96
            if v4_prefix <= 0:
                raise ValueError("catch-all proxy network (/0) is forbidden")
            net = ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/{v4_prefix}", strict=False)
        if net.prefixlen == 0:
            raise ValueError(f"catch-all proxy network {raw!r} is forbidden")
        nets.append(net)
    return tuple(nets)


def _is_trusted_ip(ip: str, nets: _TrustedNets) -> bool:
    addr = _normalize_ip(ip)
    return addr is not None and any(addr in net for net in nets)


def extract_client_ip(
    remote_ip: str,
    forwarded_for: str | None,
    trusted_proxies: Iterable[str] | _TrustedNets = (),
) -> str:
    """Return the effective client IP: honour right-most valid untrusted X-Forwarded-For hop only behind trusted proxies.

    Fails closed on untrusted connections, invalid/catch-all proxy entries, or malformed hops in X-Forwarded-For.
    """
    remote_addr = _normalize_ip(remote_ip)
    safe_remote = str(remote_addr) if remote_addr is not None else remote_ip
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in trusted_proxies:
        try:
            nets.extend(parse_trusted_proxies((item,)))
        except ValueError:
            continue
    trusted = tuple(nets)
    if remote_addr is None or not any(remote_addr in net for net in trusted) or not forwarded_for:
        return safe_remote
    hops = [part.strip() for part in forwarded_for.split(",") if part.strip()]
    if not hops:
        return safe_remote
    valid_leftmost: str | None = None
    for s in reversed(hops):
        hop_addr = _normalize_ip(s)
        if hop_addr is None:
            return safe_remote  # Fail closed on malformed hop before finding untrusted client IP
        valid_leftmost = str(hop_addr)
        if not any(hop_addr in net for net in trusted):
            return str(hop_addr)
    return valid_leftmost or safe_remote


def _check_transport_headers(rpc: Any, headers: Any) -> dict[str, Any] | None:
    """Streamable HTTP header rules. Returns a JSON-RPC error body (HTTP 400) or None."""
    req_id = rpc.get("id") if isinstance(rpc, dict) else None
    hdr_version = headers.get("MCP-Protocol-Version")
    if is_modern_request(rpc):
        meta = _request_meta(rpc)
        params = rpc.get("params") if isinstance(rpc.get("params"), dict) else {}
        checks = [("MCP-Protocol-Version", hdr_version, meta.get(META_VERSION)),
                  ("Mcp-Method", headers.get("Mcp-Method"), rpc.get("method"))]
        if rpc.get("method") in ("tools/call", "prompts/get"):
            checks.append(("Mcp-Name", headers.get("Mcp-Name"), params.get("name")))
        elif rpc.get("method") == "resources/read":
            checks.append(("Mcp-Name", headers.get("Mcp-Name"), params.get("uri")))
        for name, got, expected in checks:
            if got is None or str(got) != str(expected):
                return _jsonrpc_err(req_id, ERR_HEADER_MISMATCH, "Header mismatch", {"header": name})
        return None
    if hdr_version is None:
        return None
    if hdr_version in MODERN_PROTOCOLS:
        return _jsonrpc_err(req_id, -32602, f"Missing _meta[{META_VERSION!r}]")
    if hdr_version not in SUPPORTED_PROTOCOLS:
        return _jsonrpc_err(req_id, ERR_UNSUPPORTED_VERSION, "Unsupported protocol version", {
            "supported": list(MODERN_PROTOCOLS + SUPPORTED_PROTOCOLS), "requested": str(hdr_version)[:32]})
    return None


def _header_error_detail(rpc: Any, headers: Any, header_error: dict[str, Any]) -> str:
    """Journal detail for a transport-header refusal: which rule, the header received vs the body.
    Never includes Authorization or other headers; values are truncated (sanitized by telemetry)."""
    err = header_error.get("error") or {}
    data = err.get("data") if isinstance(err.get("data"), dict) else {}
    body = rpc if isinstance(rpc, dict) else {}
    params = body.get("params") if isinstance(body.get("params"), dict) else {}
    name = data.get("header")
    parts = [str(err.get("message", "?"))[:60]]
    if name:
        parts.append(f"entete={name} recu={str(headers.get(name))[:64]!r}")
    parts.append(f"methode={str(body.get('method'))[:40]}")
    target = params.get("name") if body.get("method") != "resources/read" else params.get("uri")
    if target is not None:
        parts.append(f"cible={str(target)[:64]}")
    parts.append(f"version_entete={str(headers.get('MCP-Protocol-Version'))[:32]}")
    parts.append(f"version_meta={str(_request_meta(rpc).get(META_VERSION))[:32]}")
    return " ".join(parts)


def build_tls_context(certfile: str, keyfile: str) -> ssl.SSLContext:
    """Server TLS context: TLS 1.2 minimum, no compression, no renegotiation (Python defaults)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_COMPRESSION
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    return ctx


def create_http_servers(
    app: GuardedMcpApp,
    *,
    auth: ScopedBearerAuth | TokenVerifier,
    host: str,
    port: int,
    metrics_host: str | None = "127.0.0.1",
    metrics_port: int | None = 8766,
    allowed_origins: frozenset[str] = frozenset(),
    rate_limiter: SlidingWindowRateLimiter | None = None,
    ssl_context: ssl.SSLContext | None = None,
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
    resource_metadata: ProtectedResourceMetadata | None = None,
    max_connections: int = DEFAULT_MAX_CONNECTIONS,
    max_connections_per_ip: int | None = DEFAULT_MAX_CONNECTIONS_PER_IP,
    conn_timeout_s: float = DEFAULT_CONN_TIMEOUT_S,
    max_body_bytes: int = MAX_HTTP_BODY_BYTES,
    trusted_proxies: frozenset[str] = frozenset(),
) -> tuple[ThreadingHTTPServer, ThreadingHTTPServer | None]:
    """Create the authenticated Streamable HTTP(S) MCP server and optional loopback metrics server.

    Pass ``ssl_context`` (see ``build_tls_context``) to serve HTTPS with TLS 1.2+ so Bearer tokens never
    cross the network in clear. The metrics server stays plain HTTP and should bind to loopback only.
    """
    body_limit = max(1_024, int(max_body_bytes))
    req_conn_timeout = max(1.0, float(conn_timeout_s))
    proxies = parse_trusted_proxies(trusted_proxies)
    limiter = rate_limiter or SlidingWindowRateLimiter()
    well_known: dict[str, dict[str, Any]] = {}
    if resource_metadata is not None:
        all_scopes = sorted(set(app.route_scopes.values()))
        well_known[urlparse(resource_metadata.metadata_url(None)).path] = resource_metadata.document(None, all_scopes)
        for route, scope in app.route_scopes.items():
            well_known[urlparse(resource_metadata.metadata_url(route)).path] = resource_metadata.document(route, [scope])

    class McpHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 5.0  # short initial timeout before headers to mitigate idle-socket DoS

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json", extra: dict[str, str] | None = None) -> None:
            self.close_connection = True
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'none'")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _client_gone(self) -> bool:
            """True if the client already closed its side (orderly FIN): its request must not start any work."""
            sock = self.connection
            try:
                readable, _, _ = select.select([sock], [], [], 0)
                if not readable:
                    return False
                if isinstance(sock, ssl.SSLSocket) and sock.pending():
                    return False
                # Peek on the raw descriptor (works under TLS too): b"" means the peer sent FIN.
                return socket.socket.recv(sock, 1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b""
            except (BlockingIOError, InterruptedError):
                return False
            except (OSError, ValueError):
                return True

        def _reject_method(self) -> None:
            self._send(405, json.dumps({"error": "Method Not Allowed"}).encode("utf-8"), extra={"Allow": "GET, POST"})

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in well_known:
                self._send(200, json.dumps(well_known[path]).encode("utf-8"))
                return
            if path.startswith(WELL_KNOWN):
                self._send(404, json.dumps({"error": "Not Found"}).encode("utf-8"))
                return
            if path == "/health":
                payload = {"status": "ok", "service": app.server_name, "profiles": sorted(app.route_scopes.values())}
                self._send(200, json.dumps(payload).encode("utf-8"))
                return
            if path in app.route_scopes:
                # Stateless Streamable HTTP (2026-07-28: GET and DELETE answer 405; no standalone SSE stream).
                self._reject_method()
                return
            self._send(404, json.dumps({"error": "Not Found"}).encode("utf-8"))

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            route_scope = app.route_scopes.get(path)
            if route_scope is None:
                self._send(404, json.dumps({"error": "Not Found"}).encode("utf-8"))
                return

            origin = self.headers.get("Origin")
            if origin is not None and origin not in allowed_origins:
                app.telemetry.record_guard_event("anonymous", "origin_denied")
                app.telemetry.log_refusal(client_id="anonymous", transport="http", reason="origin_denied")
                self._send(403, json.dumps({"error": "Forbidden origin"}).encode("utf-8"))
                return

            identity = auth.authenticate_header(self.headers.get("Authorization"))
            if identity is None:
                app.telemetry.record_guard_event("anonymous", "auth_denied")
                app.telemetry.log_refusal(client_id="anonymous", transport="http", reason="auth_denied")
                challenge = resource_metadata.challenge(path, route_scope) if resource_metadata else "Bearer"
                self._send(401, json.dumps({"error": "Unauthorized"}).encode("utf-8"), extra={"WWW-Authenticate": challenge})
                return

            if route_scope not in identity.scopes:
                app.telemetry.record_guard_event(identity.client_id, "scope_denied")
                app.telemetry.log_refusal(client_id=identity.client_id, transport="http", reason=f"scope={route_scope}")
                extra = ({"WWW-Authenticate": resource_metadata.challenge(path, route_scope, insufficient=True)}
                         if resource_metadata else None)
                self._send(403, json.dumps({"error": "Insufficient scope"}).encode("utf-8"), extra=extra)
                return

            allowed, retry_after = limiter.allow(identity.client_id, identity.rate_limit_rpm)
            if not allowed:
                app.telemetry.record_guard_event(identity.client_id, "rate_limited")
                app.telemetry.log_refusal(client_id=identity.client_id, transport="http", reason="rate_limited")
                self._send(
                    429,
                    json.dumps({"error": "Too Many Requests"}).encode("utf-8"),
                    extra={"Retry-After": str(retry_after)},
                )
                return

            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                self._send(411, json.dumps({"error": "Content-Length required"}).encode("utf-8"))
                return
            try:
                content_len = int(raw_len)
            except ValueError:
                self._send(400, json.dumps({"error": "Invalid Content-Length"}).encode("utf-8"))
                return
            if content_len < 0:
                self._send(400, json.dumps({"error": "Invalid Content-Length"}).encode("utf-8"))
                return
            if content_len > body_limit:
                self._send(413, json.dumps({"error": "Payload Too Large"}).encode("utf-8"))
                return

            body = self.rfile.read(content_len)
            try:
                rpc = json.loads(body.decode("utf-8"))
            except Exception:  # noqa: BLE001
                self._send(400, json.dumps(_jsonrpc_err(None, -32700, "Parse error")).encode("utf-8"))
                return

            header_error = _check_transport_headers(rpc, self.headers)
            if header_error is not None:
                app.telemetry.record_guard_event(identity.client_id, "header_mismatch")
                app.telemetry.log_guard_event(client_id=identity.client_id, transport="http",
                                              kind="header_mismatch", detail=_header_error_detail(rpc, self.headers, header_error))
                self._send(400, json.dumps(header_error, ensure_ascii=False).encode("utf-8"))
                return

            mode_hdr = (self.headers.get("X-MCP-Response-Mode") or "").strip().lower()
            mode_override = mode_hdr if mode_hdr in ("dual", "text-only") else None

            if not self.server._exec_slots.acquire(timeout=min(SLOT_WAIT_S, 2.0)):  # type: ignore[attr-defined]
                app.telemetry.record_guard_event(identity.client_id, "concurrency_rejected")
                app.telemetry.log_refusal(client_id=identity.client_id, transport="http", reason="concurrency_rejected")
                self._send(503, json.dumps({"error": "Server busy"}).encode("utf-8"), extra={"Retry-After": "2"})
                return
            try:
                if self._client_gone():
                    # 2026-07-28: a closed stream is a cancellation. Never start work for a client that left
                    # (abandoned retries would otherwise pile up behind slow backends).
                    app.telemetry.record_guard_event(identity.client_id, "client_gone")
                    app.telemetry.log_refusal(client_id=identity.client_id, transport="http", reason="client_gone")
                    self.close_connection = True
                    return
                try:
                    self.connection.settimeout(req_conn_timeout)
                except OSError:
                    pass
                if "text/event-stream" in (self.headers.get("Accept") or "") and app.wants_stream(rpc):
                    self._serve_sse(rpc, identity, route_scope, mode_override)
                    return
                status_code, resp_obj = app.handle_jsonrpc(
                    rpc,
                    identity=identity,
                    route_scope=route_scope,
                    transport="http",
                    response_mode_override=mode_override,
                )
            finally:
                self.server._exec_slots.release()  # type: ignore[attr-defined]
            if status_code == STATUS_NO_RESPONSE:
                return
            if resp_obj is None:
                self._send(status_code, b"")
                return
            self._send(status_code, json.dumps(resp_obj, ensure_ascii=False).encode("utf-8"))

        def _serve_sse(self, rpc: dict[str, Any], identity: ClientIdentity, route_scope: str,
                       mode_override: str | None) -> None:
            """Per-request SSE stream: progress notifications, then the response. Client disconnect = cancel."""
            self.close_connection = True
            self.send_response(200)
            for k, v in (
                ("Content-Type", "text/event-stream"),
                ("Cache-Control", "no-store"),
                ("Connection", "close"),
                ("X-Accel-Buffering", "no"),
                ("X-Content-Type-Options", "nosniff"),
            ):
                self.send_header(k, v)
            self.end_headers()
            wlock = threading.Lock()
            channel = StreamChannel()

            def write_raw(chunk: bytes) -> None:
                with wlock:
                    self.wfile.write(chunk)
                    self.wfile.flush()

            def emit(obj: dict[str, Any]) -> None:
                write_raw(f"event: message\ndata: {json.dumps(obj, ensure_ascii=False)}\n\n".encode("utf-8"))

            channel.emit = emit
            stop = threading.Event()

            def keepalive() -> None:
                while not stop.wait(SSE_KEEPALIVE_S):
                    try:
                        write_raw(b": keepalive\n\n")
                    except OSError:
                        channel.cancelled.set()
                        return

            threading.Thread(target=keepalive, daemon=True).start()
            try:
                _, resp_obj = app.handle_jsonrpc(rpc, identity=identity, route_scope=route_scope, transport="http",
                                                 response_mode_override=mode_override, channel=channel)
            finally:
                stop.set()
            if resp_obj is not None and not channel.cancelled.is_set():
                try:
                    emit(resp_obj)
                except OSError:
                    pass

        def do_PUT(self) -> None:  # noqa: N802
            self._reject_method()

        def do_DELETE(self) -> None:  # noqa: N802
            self._reject_method()

        def do_PATCH(self) -> None:  # noqa: N802
            self._reject_method()

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._reject_method()

    mcp_srv = BoundedThreadingHTTPServer(
        (host, port),
        McpHandler,
        max_concurrency=max_concurrency,
        ssl_context=ssl_context,
        on_reject=lambda kind: app.telemetry.record_guard_event("anonymous", kind),
        max_connections=max_connections,
        max_connections_per_ip=max_connections_per_ip,
        trusted_proxies=proxies,
    )

    metrics_srv: ThreadingHTTPServer | None = None
    if metrics_host and metrics_port is not None:
        class MetricsHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 5.0

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                self.close_connection = True
                if urlparse(self.path).path != "/metrics":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                payload = app.telemetry.render_prometheus().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(payload)

        metrics_srv = _ReusableThreadingHTTPServer((metrics_host, metrics_port), MetricsHandler)

    return mcp_srv, metrics_srv


def serve_http(
    app: GuardedMcpApp,
    *,
    auth: ScopedBearerAuth,
    host: str,
    port: int,
    metrics_host: str | None = "127.0.0.1",
    metrics_port: int | None = 8766,
    allowed_origins: frozenset[str] = frozenset(),
    ssl_context: ssl.SSLContext | None = None,
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
    resource_metadata: ProtectedResourceMetadata | None = None,
    max_connections: int = DEFAULT_MAX_CONNECTIONS,
    max_connections_per_ip: int | None = DEFAULT_MAX_CONNECTIONS_PER_IP,
    conn_timeout_s: float = DEFAULT_CONN_TIMEOUT_S,
    max_body_bytes: int = MAX_HTTP_BODY_BYTES,
    trusted_proxies: frozenset[str] = frozenset(),
) -> None:
    mcp_srv, metrics_srv = create_http_servers(
        app,
        auth=auth,
        host=host,
        port=port,
        metrics_host=metrics_host,
        metrics_port=metrics_port,
        allowed_origins=allowed_origins,
        ssl_context=ssl_context,
        max_concurrency=max_concurrency,
        resource_metadata=resource_metadata,
        max_connections=max_connections,
        max_connections_per_ip=max_connections_per_ip,
        conn_timeout_s=conn_timeout_s,
        max_body_bytes=max_body_bytes,
        trusted_proxies=trusted_proxies,
    )
    if metrics_srv is not None:
        t = threading.Thread(target=metrics_srv.serve_forever, daemon=True)
        t.start()
    try:
        mcp_srv.serve_forever()
    finally:
        mcp_srv.server_close()
        if metrics_srv is not None:
            metrics_srv.shutdown()
            metrics_srv.server_close()


def serve_stdio(
    app: GuardedMcpApp,
    *,
    client_id: str = "stdio-local",
    route_scope: str = "ro",
    response_mode: str = "dual",
    stdin: Any = None,
    stdout: Any = None,
    max_workers: int = 1,
) -> int:
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    identity = ClientIdentity(
        client_id=client_id,
        scopes=frozenset({route_scope}),
        response_mode=response_mode,
        rate_limit_rpm=600,
    )
    import queue as _queue

    wlock = threading.Lock()

    def write(obj: dict[str, Any]) -> None:
        with wlock:
            out_stream.write(json.dumps(obj, ensure_ascii=False) + "\n")
            out_stream.flush()

    def run_rpc(obj: Any) -> None:
        channel = StreamChannel(emit=write)
        try:
            status, resp_obj = app.handle_jsonrpc(obj, identity=identity, route_scope=route_scope,
                                                  transport="stdio", channel=channel)
        except Exception:  # noqa: BLE001 — worker must survive any request
            req_id = obj.get("id") if isinstance(obj, dict) else None
            status, resp_obj = 500, _jsonrpc_err(req_id, -32603, "Internal error")
        if resp_obj is not None and status != STATUS_NO_RESPONSE:
            write(resp_obj)

    workers = max(1, int(max_workers))
    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="mcp-stdio-worker") as pool:
            for raw_line in in_stream:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    rpc = json.loads(line)
                except Exception:  # noqa: BLE001
                    write(_jsonrpc_err(None, -32700, "Parse error"))
                    continue
                if isinstance(rpc, dict) and rpc.get("method") == "notifications/cancelled":
                    params = rpc.get("params") if isinstance(rpc.get("params"), dict) else {}
                    app.cancel(identity.client_id, "stdio", params.get("requestId"))
                    continue
                pool.submit(run_rpc, rpc)
        return 0

    # Requests run in order on one worker thread; the reader thread stays free to receive
    # notifications/cancelled for the call in progress (the stdio cancellation mechanism).
    work: _queue.Queue = _queue.Queue(maxsize=MAX_INFLIGHT)

    def worker() -> None:
        while True:
            item = work.get()
            if item is None:
                return
            kind, obj = item
            if kind == "reply":
                write(obj)
                continue
            run_rpc(obj)

    th = threading.Thread(target=worker, name="mcp-stdio-worker", daemon=True)
    th.start()
    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            rpc = json.loads(line)
        except Exception:  # noqa: BLE001
            work.put(("reply", _jsonrpc_err(None, -32700, "Parse error")))
            continue
        if isinstance(rpc, dict) and rpc.get("method") == "notifications/cancelled":
            params = rpc.get("params") if isinstance(rpc.get("params"), dict) else {}
            app.cancel(identity.client_id, "stdio", params.get("requestId"))
            continue
        work.put(("rpc", rpc))
    work.put(None)
    th.join()
    return 0
