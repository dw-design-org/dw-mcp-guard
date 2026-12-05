"""End-to-end deployment test following BLUEPRINT-PME.md: real process, TLS 1.2+, hashed tokens (0600),
PME policy, ro/ops profiles, signed out-of-band HITL webhook, OAuth metadata, loopback metrics, RSS budget,
legacy (initialize) and stateless 2026-07-28 clients."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dw_mcp_guard.hitl import verify_signature  # noqa: E402

MODERN = "2026-07-28"
RO_TOKEN = "pme_ro_token_" + "r" * 24
OPS_TOKEN = "pme_ops_token_" + "o" * 24
HITL_SECRET = b"pme-hitl-shared-secret-0123456789"
# Measured ~30 MiB on Python 3.14 with TLS (stdlib ssl+http alone ~22 MiB): budget with headroom.
RSS_BUDGET_KIB = 40 * 1024


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Webhook(BaseHTTPRequestHandler):
    received: list = []

    def log_message(self, *_a):
        return

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        ok = verify_signature(HITL_SECRET, self.headers.get("X-DW-Timestamp"), "POST", self.path, body,
                              self.headers.get("X-DW-Signature"))
        _Webhook.received.append((ok, json.loads(body)))
        data = json.dumps({"ref": "it-4242", "status": "pending"} if ok else {"message": "bad signature"}).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@unittest.skipIf(shutil.which("openssl") is None or not Path("/proc/self/status").exists(), "needs openssl and /proc")
class TestBlueprintDeployment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        cls.cert, key = d / "cert.pem", d / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                        "-out", str(cls.cert), "-days", "1", "-subj", "/CN=127.0.0.1",
                        "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
        tokens = d / "tokens.json"
        tokens.write_text(json.dumps({"clients": [
            {"client_id": "agent-ro", "sha256": hashlib.sha256(RO_TOKEN.encode()).hexdigest(), "scopes": ["ro"],
             "rate_limit_rpm": 600},
            {"client_id": "agent-ops", "sha256": hashlib.sha256(OPS_TOKEN.encode()).hexdigest(), "scopes": ["ops"],
             "rate_limit_rpm": 600},
        ]}), encoding="utf-8")
        os.chmod(tokens, 0o600)
        secret = d / "hitl.key"
        secret.write_bytes(HITL_SECRET)
        os.chmod(secret, 0o600)

        cls.hook = HTTPServer(("127.0.0.1", 0), _Webhook)
        threading.Thread(target=cls.hook.serve_forever, daemon=True).start()
        cls.port, cls.metrics_port = _free_port(), _free_port()
        cls.proc = subprocess.Popen(
            [sys.executable, "-I", str(ROOT / "examples" / "pme_server.py"), "--tokens", str(tokens),
             "--port", str(cls.port), "--metrics-port", str(cls.metrics_port),
             "--tls-cert", str(cls.cert), "--tls-key", str(key),
             "--hitl-url", f"http://127.0.0.1:{cls.hook.server_address[1]}/approval",
             "--hitl-secret-file", str(secret), "--hitl-insecure-loopback",
             "--resource", "https://mcp.client.fr", "--authorization-server", "https://login.client.fr"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        cls.ctx = ssl.create_default_context(cafile=str(cls.cert))
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                c = http.client.HTTPSConnection("127.0.0.1", cls.port, timeout=2, context=cls.ctx)
                c.request("GET", "/health")
                if c.getresponse().status == 200:
                    break
            except OSError:
                time.sleep(0.1)
        else:
            cls.proc.kill()
            raise RuntimeError(cls.proc.stderr.read().decode())

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(5)
        cls.proc.stdout.close()
        cls.proc.stderr.close()
        cls.hook.shutdown()
        cls.hook.server_close()
        cls.tmp.cleanup()

    def call(self, path, body, token, modern=False):
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        if modern:
            body.setdefault("params", {}).setdefault("_meta", {}).update({
                "io.modelcontextprotocol/protocolVersion": MODERN,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "e2e", "version": "1"},
            })
            headers.update({"MCP-Protocol-Version": MODERN, "Mcp-Method": body["method"]})
            if body["method"] == "tools/call":
                headers["Mcp-Name"] = body["params"]["name"]
        c = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=10, context=self.ctx)
        c.request("POST", path, body=json.dumps(body), headers=headers)
        r = c.getresponse()
        raw = r.read().decode()
        c.close()
        if r.getheader("Content-Type") == "text/event-stream":
            return r, [json.loads(line[6:]) for line in raw.splitlines() if line.startswith("data: ")]
        return r, json.loads(raw) if raw else None

    def test_01_legacy_client(self):
        r, init = self.call("/mcp/ro", {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                        "params": {"protocolVersion": "2025-06-18"}}, RO_TOKEN)
        self.assertEqual(init["result"]["serverInfo"]["name"], "pme-mcp")
        _, lst = self.call("/mcp/ro", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, RO_TOKEN)
        self.assertEqual([t["name"] for t in lst["result"]["tools"]], ["erp_status"])  # ops tool not visible
        _, res = self.call("/mcp/ro", {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                       "params": {"name": "erp_status", "arguments": {}}}, RO_TOKEN)
        blob = json.dumps(res, ensure_ascii=False)
        self.assertNotIn("Pme2026Secret", blob)  # OutputGuard on structuredContent too
        self.assertEqual(len(res["result"]["structuredContent"]["data"]["services"]), 3)

    def test_02_stateless_client_discover_progress(self):
        _, disc = self.call("/mcp/ro", {"jsonrpc": "2.0", "id": 1, "method": "server/discover"}, RO_TOKEN, modern=True)
        self.assertEqual(disc["result"]["supportedVersions"], [MODERN])
        self.assertIn("validation humaine", disc["result"]["instructions"])
        r, events = self.call("/mcp/ro", {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "erp_status", "arguments": {}, "_meta": {"progressToken": "p1"}}}, RO_TOKEN, modern=True)
        self.assertEqual(r.getheader("Content-Type"), "text/event-stream")
        progress = [e["params"]["progress"] for e in events if e.get("method") == "notifications/progress"]
        # 50 ms per step < 100 ms anti-flood interval: intermediate steps may be dropped, the final one never is.
        self.assertEqual(progress, sorted(set(progress)))
        self.assertEqual((progress[0], progress[-1]), (1.0, 3.0))
        final = events[-1]["result"]
        self.assertEqual(final["resultType"], "complete")
        self.assertFalse(final["isError"])
        _, bad = self.call("/mcp/ro", {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                       "params": {"name": "erp_status", "arguments": {"service": "compta"}}},
                           RO_TOKEN, modern=True)
        self.assertTrue(bad["result"]["isError"])
        self.assertIn("Arguments invalides", bad["result"]["content"][0]["text"])

    def test_03_profiles_and_signed_hitl(self):
        r, _ = self.call("/mcp/ops", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, RO_TOKEN)
        self.assertEqual(r.status, 403)
        self.assertIn('error="insufficient_scope"', r.getheader("WWW-Authenticate"))
        _Webhook.received.clear()
        _, res = self.call("/mcp/ops", {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                        "params": {"name": "erp_restart", "arguments": {"service": "erp"}}},
                           OPS_TOKEN, modern=True)
        self.assertEqual(res["result"]["structuredContent"]["hitl_ref"], "it-4242")
        self.assertIn("Rien n'est exécuté sans validation", res["result"]["content"][0]["text"])
        self.assertEqual(len(_Webhook.received), 1)
        signed, payload = _Webhook.received[0]
        self.assertTrue(signed)
        self.assertEqual((payload["action"], payload["target"], payload["requester"]), ("restart", "erp", "agent-ops"))

    def test_04_oauth_metadata_tls_metrics_and_footprint(self):
        c = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=5, context=self.ctx)
        c.request("GET", "/.well-known/oauth-protected-resource/mcp/ops")
        doc = json.loads(c.getresponse().read())
        self.assertEqual((doc["resource"], doc["scopes_supported"]), ("https://mcp.client.fr/mcp/ops", ["mcp:ops"]))
        c.request("POST", "/mcp/ro", body="{}", headers={"Content-Type": "application/json"})
        r = c.getresponse()
        r.read()
        self.assertEqual(r.status, 401)
        self.assertIn("resource_metadata=", r.getheader("WWW-Authenticate"))
        self.assertIn(c.sock.version() if c.sock else "TLSv1.3", ("TLSv1.2", "TLSv1.3"))
        c.close()
        with self.assertRaises((OSError, http.client.HTTPException)):
            plain = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
            plain.request("GET", "/health")
            plain.getresponse()

        m = http.client.HTTPConnection("127.0.0.1", self.metrics_port, timeout=5)
        m.request("GET", "/metrics")
        prom = m.getresponse().read().decode()
        self.assertIn('mcp_tool_calls_total{server="pme-mcp"', prom)
        self.assertIn('kind="secret_redacted"', prom)

        rss = next(int(line.split()[1]) for line in Path(f"/proc/{self.proc.pid}/status").read_text().splitlines()
                   if line.startswith("VmRSS:"))
        self.assertLess(rss, RSS_BUDGET_KIB, f"RSS {rss} KiB")
        print(f"\n  blueprint e2e: RSS {rss / 1024:.1f} MiB (budget 40 MiB)", file=sys.stderr)


if __name__ == "__main__":
    unittest.main()
