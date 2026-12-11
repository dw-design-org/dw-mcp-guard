"""Journal sink without /dev/log: no fork per audit line (DW Core Q4 measurement, 2026-12-11)."""

from __future__ import annotations

import os
import socket
import tempfile
import unittest
from unittest import mock

from dw_mcp_guard import telemetry
from dw_mcp_guard.telemetry import SyslogSocketSink


class TestSyslogSinkFallback(unittest.TestCase):
    def test_no_socket_and_no_logger_forks_once_then_backs_off(self) -> None:
        sink = SyslogSocketSink(path="/nonexistent/dw-test-log")
        with mock.patch.object(telemetry, "_logger_subprocess_sink", return_value=False) as fallback:
            for i in range(50):
                sink("dw-test", f"line {i}")
        self.assertEqual(fallback.call_count, 1, "one fallback attempt, not one fork per line")
        self.assertEqual(sink.dropped, 50)

    def test_retry_after_backoff(self) -> None:
        sink = SyslogSocketSink(path="/nonexistent/dw-test-log")
        with mock.patch.object(telemetry, "_logger_subprocess_sink", return_value=False) as fallback:
            sink("dw-test", "a")
            with mock.patch.object(telemetry.time, "monotonic", return_value=10**9):
                sink("dw-test", "b")
        self.assertEqual(fallback.call_count, 2, "both paths are retried once the window is over")

    def test_logger_reporting_success_is_rate_limited_too(self) -> None:
        """busybox `logger` exits 0 without /dev/log: success must not mean one fork per line."""
        sink = SyslogSocketSink(path="/nonexistent/dw-test-log")
        with mock.patch.object(telemetry, "_logger_subprocess_sink", return_value=True) as fallback:
            for i in range(3):
                sink("dw-test", f"line {i}")
            self.assertEqual(fallback.call_count, 1)
            self.assertEqual(sink.dropped, 2)
            with mock.patch.object(telemetry.time, "monotonic", return_value=10**9):
                sink("dw-test", "next window")
        self.assertEqual(fallback.call_count, 2)
        self.assertIn("2 line(s) dropped", fallback.call_args.args[1], "the drop count is reported, not silent")

    @unittest.skipUnless(hasattr(socket, "AF_UNIX"), "AF_UNIX datagram sockets")
    def test_socket_coming_back_is_used_at_once(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "log")
            sink = SyslogSocketSink(path=path)
            with mock.patch.object(telemetry, "_logger_subprocess_sink", return_value=False):
                sink("dw-test", "lost")  # no socket, no logger: back-off window starts
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            srv.bind(path)
            srv.settimeout(2)
            try:
                sink("dw-test", "back")  # inside the window, but journald is back
                self.assertIn(b"dw-test: back", srv.recv(4096))
            finally:
                srv.close()

    @unittest.skipUnless(hasattr(socket, "AF_UNIX"), "AF_UNIX datagram sockets")
    def test_socket_path_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "log")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            srv.bind(path)
            srv.settimeout(2)
            try:
                sink = SyslogSocketSink(path=path)
                with mock.patch.object(telemetry, "_logger_subprocess_sink") as fallback:
                    sink("dw-test", "hello")
                self.assertIn(b"dw-test: hello", srv.recv(4096))
                fallback.assert_not_called()
            finally:
                srv.close()


class TestServerNoDelay(unittest.TestCase):
    def test_accepted_tcp_connections_have_nodelay(self) -> None:
        """Headers then body on a kept-alive connection must not wait for the client's delayed ACK (~40 ms)."""
        from http.server import BaseHTTPRequestHandler

        from dw_mcp_guard.mcp_server import BoundedThreadingHTTPServer

        srv = BoundedThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler, max_concurrency=1,
                                         ssl_context=None)
        client = socket.create_connection(srv.server_address, timeout=2)
        try:
            sock, _addr = srv.get_request()
            try:
                self.assertNotEqual(sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY), 0)
            finally:
                sock.close()
        finally:
            client.close()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
