"""Prometheus text exposition and journald audit telemetry (key=value lines, zero secrets)."""

from __future__ import annotations

from collections import defaultdict
import re
import socket
import subprocess
import threading
import time
from typing import Callable

DURATION_BUCKETS = (0.1, 0.5, 1.0, 2.0, 5.0, 15.0, 30.0, 60.0)
_CODE_REDACT = re.compile(r"(^| )([0-9]{4}|[0-9a-f]{32,})(?= |$)")
_LABEL_RE = re.compile(r"[^A-Za-z0-9_.:-]")
DEFAULT_MAX_ACTION_VALUES = 64
LABEL_OTHER = "_other"
LABEL_MAX_LEN = 48


def _prom_escape(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _sanitize_log_field(val: str, limit: int = 120) -> str:
    cleaned = "".join(ch if (32 <= ord(ch) < 127 or ord(ch) >= 160) else "?" for ch in str(val or ""))
    cleaned = _CODE_REDACT.sub(r"\1****", cleaned)
    return cleaned[:limit]


SYSLOG_SOCKET = "/dev/log"
_SYSLOG_PRI_USER_NOTICE = 13  # facility user(1) * 8 + notice(5), same as `logger` default
_TAG_RE = re.compile(r"[^A-Za-z0-9_.-]")
SINK_RETRY_S = 30.0  # while /dev/log is unavailable, fork `logger` at most this often (never once per line)


class SyslogSocketSink:
    """Non-blocking journald sink writing RFC 3164 datagrams to /dev/log (no fork per audit line).

    The socket is tried on every line (a cheap syscall: journald coming back is used at once). While it is
    unavailable (typically a container without ``/dev/log``), ``/usr/bin/logger`` is forked at most once per
    ``SINK_RETRY_S`` seconds, carrying the count of lines dropped since; other lines are counted in ``dropped``.
    Forking on every line cost ~4 ms of a 20-call burst each (busybox ``logger`` even reports success without
    ``/dev/log``), so a working-looking ``logger`` is rate-limited too.
    """

    def __init__(self, path: str = SYSLOG_SOCKET) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._unavailable_until = 0.0
        self.dropped = 0
        self._dropped_reported = 0

    def _connect_unlocked(self) -> socket.socket:
        if self._sock is None:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            sock.settimeout(1.0)
            try:
                sock.connect(self.path)
            except OSError:
                sock.close()
                raise
            self._sock = sock
        return self._sock

    def __call__(self, tag: str, message: str) -> None:
        safe_tag = _TAG_RE.sub("_", tag)[:32] or "dw-mcp-guard"
        payload = f"<{_SYSLOG_PRI_USER_NOTICE}>{safe_tag}: {message}".encode("utf-8", errors="replace")
        with self._lock:
            for _ in range(2):  # one reconnect if journald was restarted
                try:
                    self._connect_unlocked().send(payload)
                    self._unavailable_until = 0.0
                    return
                except OSError:
                    if self._sock is not None:
                        self._sock.close()
                    self._sock = None
            now = time.monotonic()
            if now < self._unavailable_until:
                self.dropped += 1
                return
            self._unavailable_until = now + SINK_RETRY_S
            pending, self._dropped_reported = self.dropped - self._dropped_reported, self.dropped
        note = f" (journal socket unavailable: {pending} line(s) dropped since last report)" if pending else ""
        if not _logger_subprocess_sink(safe_tag, message + note):
            with self._lock:
                self.dropped += 1


def _logger_subprocess_sink(tag: str, message: str) -> bool:
    """Write one line with ``logger``; True only if it reported success."""
    try:
        done = subprocess.run(
            ["/usr/bin/logger", "-t", tag, "--", message],
            capture_output=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


default_journald_sink = SyslogSocketSink()


class GuardTelemetry:
    """Thread-safe Prometheus metrics + journald audit sink (zero secrets/PII)."""

    def __init__(
        self,
        *,
        server_name: str = "dw-mcp-guard",
        journal_tag: str = "dw-mcp-guard",
        journal_sink: Callable[[str, str], None] | None = default_journald_sink,
        max_action_values: int = DEFAULT_MAX_ACTION_VALUES,
    ) -> None:
        self.server_name = server_name
        # ``action`` comes from agent-supplied arguments: cap distinct values per tool so a looping or
        # hostile agent cannot blow up Prometheus cardinality (extra values are folded into "_other").
        self.max_action_values = max(1, int(max_action_values))
        self._actions_seen: dict[str, set[str]] = defaultdict(set)
        self.journal_tag = journal_tag
        self.journal_sink = journal_sink
        self._lock = threading.Lock()
        self._calls: dict[tuple[str, str, str, str], int] = defaultdict(int)
        self._dur_sum: dict[tuple[str, str], float] = defaultdict(float)
        self._dur_count: dict[tuple[str, str], int] = defaultdict(int)
        self._dur_buckets: dict[tuple[str, str, float], int] = defaultdict(int)
        self._guard_events: dict[tuple[str, str], int] = defaultdict(int)
        self._hitl_requests: dict[tuple[str, str], int] = defaultdict(int)

    def _action_label_unlocked(self, scope: str, action: str) -> str:
        label = _LABEL_RE.sub("_", str(action or ""))[:LABEL_MAX_LEN] or "?"
        seen = self._actions_seen[scope]
        if label in seen:
            return label
        if len(seen) >= self.max_action_values:
            return LABEL_OTHER
        seen.add(label)
        return label

    def record_call(
        self,
        *,
        client_id: str,
        tool: str,
        action: str,
        status: str,
        duration_s: float,
    ) -> None:
        with self._lock:
            action = self._action_label_unlocked(f"call:{tool}", action)
            self._calls[(client_id, tool, action, status)] += 1
            self._dur_sum[(client_id, tool)] += duration_s
            self._dur_count[(client_id, tool)] += 1
            for bound in DURATION_BUCKETS:
                if duration_s <= bound:
                    self._dur_buckets[(client_id, tool, bound)] += 1

    def record_guard_event(self, client_id: str, kind: str, count: int = 1) -> None:
        if count <= 0:
            return
        with self._lock:
            self._guard_events[(client_id, kind)] += count

    def record_hitl_request(self, client_id: str, action: str) -> None:
        with self._lock:
            action = self._action_label_unlocked("hitl", action)
            self._hitl_requests[(client_id, action)] += 1

    def log_call(
        self,
        *,
        verb: str,
        client_id: str,
        transport: str,
        args_summary: str,
        rc: int,
        duration_ms: int,
        input_bytes: int,
        output_bytes: int,
        masked_lines: int,
        secrets_redacted: int,
        truncated: bool,
    ) -> None:
        if not self.journal_sink:
            return
        safe_args = _sanitize_log_field(args_summary)
        safe_client = _sanitize_log_field(client_id, limit=32)
        safe_verb = _sanitize_log_field(verb, limit=40)
        msg = (
            f"verbe={safe_verb} client={safe_client} transport={transport} args=[{safe_args}] "
            f"rc={rc} duree_ms={duration_ms} octets={input_bytes} sortie_octets={output_bytes} "
            f"lignes_masquees={masked_lines} secrets_masques={secrets_redacted} tronque={1 if truncated else 0}"
        )
        self.journal_sink(self.journal_tag, msg)

    def log_refusal(self, *, client_id: str, transport: str, reason: str) -> None:
        if not self.journal_sink:
            return
        safe_client = _sanitize_log_field(client_id, limit=32)
        safe_reason = _sanitize_log_field(reason, limit=120)
        self.journal_sink(
            self.journal_tag,
            f"verbe=REFUSE client={safe_client} transport={transport} commande=[{safe_reason}]",
        )

    def log_guard_event(self, *, client_id: str, transport: str, kind: str, detail: str) -> None:
        """Journal line for a guard event that is otherwise only counted (header_mismatch,
        input_schema_violation in log mode). No `verbe=` prefix on purpose: these are neither
        tool calls nor REFUSE lines, so call/refusal counters built on `verbe=` ignore them."""
        if not self.journal_sink:
            return
        safe_kind = _sanitize_log_field(kind, limit=40)
        safe_client = _sanitize_log_field(client_id, limit=32)
        safe_detail = _sanitize_log_field(detail, limit=240).replace("[", "(").replace("]", ")")
        self.journal_sink(
            self.journal_tag,
            f"garde={safe_kind} client={safe_client} transport={transport} detail=[{safe_detail}]",
        )

    def render_prometheus(self) -> str:
        srv = _prom_escape(self.server_name)
        lines: list[str] = []
        with self._lock:
            lines += [
                "# HELP mcp_tool_calls_total Total MCP tool calls handled by dw-mcp-guard",
                "# TYPE mcp_tool_calls_total counter",
            ]
            for (cid, tool, act, status), val in sorted(self._calls.items()):
                lines.append(
                    f'mcp_tool_calls_total{{server="{srv}",client="{_prom_escape(cid)}",'
                    f'tool="{_prom_escape(tool)}",action="{_prom_escape(act)}",status="{_prom_escape(status)}"}} {val}'
                )

            lines += [
                "# HELP mcp_tool_duration_seconds Duration of MCP tool calls in seconds",
                "# TYPE mcp_tool_duration_seconds histogram",
            ]
            for (cid, tool), cnt in sorted(self._dur_count.items()):
                c_esc, t_esc = _prom_escape(cid), _prom_escape(tool)
                for bound in DURATION_BUCKETS:
                    b_val = self._dur_buckets.get((cid, tool, bound), 0)
                    lines.append(
                        f'mcp_tool_duration_seconds_bucket{{server="{srv}",client="{c_esc}",tool="{t_esc}",le="{bound}"}} {b_val}'
                    )
                lines.append(
                    f'mcp_tool_duration_seconds_bucket{{server="{srv}",client="{c_esc}",tool="{t_esc}",le="+Inf"}} {cnt}'
                )
                lines.append(
                    f'mcp_tool_duration_seconds_sum{{server="{srv}",client="{c_esc}",tool="{t_esc}"}} {self._dur_sum[(cid, tool)]:.6f}'
                )
                lines.append(
                    f'mcp_tool_duration_seconds_count{{server="{srv}",client="{c_esc}",tool="{t_esc}"}} {cnt}'
                )

            lines += [
                "# HELP mcp_guard_events_total Security and guard events emitted by dw-mcp-guard",
                "# TYPE mcp_guard_events_total counter",
            ]
            for (cid, kind), val in sorted(self._guard_events.items()):
                lines.append(
                    f'mcp_guard_events_total{{server="{srv}",client="{_prom_escape(cid)}",kind="{_prom_escape(kind)}"}} {val}'
                )

            lines += [
                "# HELP mcp_hitl_requests_total HITL approval requests submitted via MCP",
                "# TYPE mcp_hitl_requests_total counter",
            ]
            for (cid, act), val in sorted(self._hitl_requests.items()):
                lines.append(
                    f'mcp_hitl_requests_total{{server="{srv}",client="{_prom_escape(cid)}",action="{_prom_escape(act)}"}} {val}'
                )
        return "\n".join(lines) + "\n"
