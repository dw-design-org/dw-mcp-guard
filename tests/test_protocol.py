"""MCP protocol conformance tests: schemas, 2026-07-28 stateless requests, Streamable HTTP, SSE, cancel, OAuth."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import http.client
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import dw_mcp_guard.mcp_server as ms  # noqa: E402
from dw_mcp_guard.auth import ClientIdentity, ScopedBearerAuth  # noqa: E402
from dw_mcp_guard.mcp_server import (  # noqa: E402
    META_CLIENT_CAPS,
    META_SERVER_INFO,
    META_VERSION,
    GuardedMcpApp,
    ToolDef,
    ToolOutcome,
    create_http_servers,
    serve_stdio,
)
from dw_mcp_guard.oauth import ChainedVerifier, IntrospectionVerifier, ProtectedResourceMetadata  # noqa: E402
from dw_mcp_guard.output_guard import OutputGuard  # noqa: E402
from dw_mcp_guard.schema import SchemaError, check_schema, validate  # noqa: E402
from dw_mcp_guard.telemetry import GuardTelemetry  # noqa: E402

MODERN = "2026-07-28"
TOKEN = "dwmg_proto_token_1234567890abcdef"
IDENT = ClientIdentity(client_id="c1", scopes=frozenset({"ro"}))
SCHEMA = {
    "type": "object",
    "properties": {
        "action": {"type": "string", "enum": ["list", "show"]},
        "limit": {"type": "integer", "minimum": 1, "maximum": 50},
    },
    "required": ["action"],
    "additionalProperties": False,
}
OUT_SCHEMA = {"type": "object", "properties": {"items": {"type": "array", "items": {"type": "string"}}},
              "required": ["items"]}


def meta(**extra):
    return {"_meta": {META_VERSION: MODERN, META_CLIENT_CAPS: {}, **extra}}


def make_app(*, handler=None, input_validation="strict", output_schema=OUT_SCHEMA, wants_context=False, data=None):
    def default(_a, _i, *_ctx):
        return ToolOutcome(verb="inv", args_summary="", raw_text="ok\n", exit_code=0,
                           structured_data={"items": ["a", "b"]} if data is None else data)

    tool = ToolDef(name="inventory", description="inv", input_schema=SCHEMA, scopes=frozenset({"ro"}),
                   handler=handler or default, output_schema=output_schema, wants_context=wants_context)
    return GuardedMcpApp(server_name="proto", tools=[tool], output_guard=OutputGuard(),
                         telemetry=GuardTelemetry(server_name="proto", journal_sink=None),
                         input_validation=input_validation)


def rpc(app, method, params=None, *, ident=IDENT, rid=1):
    body = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        body["params"] = params
    return app.handle_jsonrpc(body, identity=ident, route_scope="ro", transport="test")


class TestSchemaValidator(unittest.TestCase):
    def test_validate_core_keywords(self):
        self.assertEqual(validate({"action": "list", "limit": 5}, SCHEMA), [])
        errs = validate({"action": "drop", "limit": 0, "extra": 1}, SCHEMA)
        self.assertEqual(len(errs), 3, errs)
        self.assertTrue(validate({"limit": True, "action": "list"}, SCHEMA))  # bool is not an integer
        self.assertTrue(validate({}, SCHEMA))
        s = {"$defs": {"name": {"type": "string", "pattern": "^[a-z]+$", "maxLength": 5}},
             "type": "array", "items": {"$ref": "#/$defs/name"}, "uniqueItems": True, "maxItems": 3}
        check_schema(s)
        self.assertEqual(validate(["ab", "cd"], s), [])
        self.assertTrue(validate(["ab", "ab"], s))
        self.assertTrue(validate(["AB"], s))
        self.assertTrue(validate(["abcdefg"], s))
        one = {"oneOf": [{"type": "string"}, {"type": "integer"}]}
        self.assertEqual(validate(3, one), [])
        self.assertTrue(validate(3.5, one))
        self.assertEqual(validate(None, {"anyOf": [{"type": "null"}, {"type": "string"}]}), [])
        self.assertTrue(validate("x", {"not": {"type": "string"}}))

    def test_check_schema_fail_closed(self):
        for bad in (
            {"type": "object", "if": {"type": "string"}},          # keyword not enforced -> refused
            {"$ref": "https://evil.example/schema.json"},          # never fetched
            {"$ref": "#/$defs/missing"},
            {"type": "strng"},
            {"pattern": "("},
            {"anyOf": [{}] * 17},
            "not-a-schema",
        ):
            with self.assertRaises(SchemaError, msg=repr(bad)[:60]):
                check_schema(bad)
        deep: dict = {"type": "object"}
        for _ in range(40):
            deep = {"type": "object", "properties": {"x": deep}}
        with self.assertRaises(SchemaError):
            check_schema(deep)
        with self.assertRaises(SchemaError):
            make_app(output_schema={"type": "object", "unevaluatedProperties": False})


class TestToolsSchemas(unittest.TestCase):
    def test_input_validation_modes(self):
        app = make_app()
        _, resp = rpc(app, "tools/call", {"name": "inventory", "arguments": {"action": "drop"}})
        res = resp["result"]
        self.assertTrue(res["isError"])  # tool execution error, not a protocol error
        self.assertIn("inventory", res["content"][0]["text"])
        self.assertIn("must be one of", res["content"][0]["text"])
        self.assertNotIn("structuredContent", res)  # outputSchema tool: no non-conforming structured result
        self.assertIn('kind="input_schema_violation"', app.telemetry.render_prometheus())

        log_app = make_app(input_validation="log")
        _, resp = rpc(log_app, "tools/call", {"name": "inventory", "arguments": {"action": "drop"}})
        self.assertFalse(resp["result"]["isError"])
        self.assertIn('kind="input_schema_violation"', log_app.telemetry.render_prometheus())
        _, resp = rpc(make_app(input_validation="off"), "tools/call", {"name": "inventory", "arguments": {"x": 1}})
        self.assertFalse(resp["result"]["isError"])
        with self.assertRaises(ValueError):
            make_app(input_validation="lenient")

    def test_output_schema_published_and_enforced(self):
        app = make_app()
        _, resp = rpc(app, "tools/list")
        tool = resp["result"]["tools"][0]
        self.assertEqual(tool["outputSchema"]["type"], "object")
        self.assertEqual(tool["outputSchema"]["oneOf"][0]["properties"]["data"], OUT_SCHEMA)
        self.assertIn("data", tool["outputSchema"]["oneOf"][0]["required"])
        self.assertEqual(tool["outputSchema"]["oneOf"][1]["properties"]["status"], {"const": "approval_required"})
        text_only = ClientIdentity(client_id="c1", scopes=frozenset({"ro"}), response_mode="text-only")
        self.assertNotIn("outputSchema", rpc(app, "tools/list", ident=text_only)[1]["result"]["tools"][0])

        _, ok = rpc(app, "tools/call", {"name": "inventory", "arguments": {"action": "list"}})
        sc = ok["result"]["structuredContent"]
        self.assertEqual(validate(sc, tool["outputSchema"]), [])

        bad = make_app(data={"items": [1, 2]})
        _, resp = rpc(bad, "tools/call", {"name": "inventory", "arguments": {"action": "list"}})
        self.assertTrue(resp["result"]["isError"])
        self.assertNotIn("structuredContent", resp["result"])
        self.assertIn('kind="output_schema_violation"', bad.telemetry.render_prometheus())


class TestStatelessProtocol(unittest.TestCase):
    def test_discover_and_modern_results(self):
        app = make_app()
        st, resp = rpc(app, "server/discover", meta())
        self.assertEqual(st, 200)
        r = resp["result"]
        self.assertEqual(r["supportedVersions"], [MODERN])
        self.assertEqual(r["capabilities"], {"tools": {}})
        self.assertEqual((r["resultType"], r["cacheScope"]), ("complete", "public"))
        self.assertGreater(r["ttlMs"], 0)
        self.assertEqual(r["_meta"][META_SERVER_INFO]["name"], "proto")

        _, lst = rpc(app, "tools/list", meta())
        self.assertEqual((lst["result"]["resultType"], lst["result"]["cacheScope"]), ("complete", "private"))
        self.assertIn("ttlMs", lst["result"])
        _, call = rpc(app, "tools/call", {"name": "inventory", "arguments": {"action": "list"}, **meta()})
        self.assertEqual(call["result"]["resultType"], "complete")
        self.assertEqual(call["result"]["_meta"][META_SERVER_INFO]["name"], "proto")

    def test_versions_capabilities_and_removed_methods(self):
        app = make_app()
        st, resp = rpc(app, "tools/list", {"_meta": {META_VERSION: "1900-01-01", META_CLIENT_CAPS: {}}})
        self.assertEqual((st, resp["error"]["code"]), (400, -32022))
        self.assertEqual(resp["error"]["data"]["requested"], "1900-01-01")
        self.assertIn(MODERN, resp["error"]["data"]["supported"])
        st, resp = rpc(app, "tools/list", {"_meta": {META_VERSION: MODERN}})
        self.assertEqual((st, resp["error"]["code"]), (400, -32602))
        st, resp = rpc(app, "ping", meta())
        self.assertEqual((st, resp["error"]["code"]), (404, -32601))
        st, resp = rpc(app, "initialize", {"protocolVersion": MODERN, **meta()})
        self.assertEqual((st, resp["error"]["code"]), (400, -32022))
        st, resp = rpc(app, "nope/method", meta())
        self.assertEqual(st, 404)

        # Legacy clients keep working unchanged (dual-era server)
        st, resp = rpc(app, "initialize", {"protocolVersion": "2025-06-18"})
        self.assertEqual(resp["result"]["protocolVersion"], "2025-06-18")
        self.assertNotIn("resultType", resp["result"])
        self.assertEqual(rpc(app, "ping")[1]["result"], {})
        self.assertEqual(rpc(app, "nope/method")[0], 200)
        self.assertNotIn("resultType", rpc(app, "tools/list")[1]["result"])


class _HttpBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        tp = Path(self.tmp.name) / "tokens.json"
        tp.write_text(json.dumps({"clients": [{"client_id": "c1", "sha256": hashlib.sha256(TOKEN.encode()).hexdigest(),
                                               "scopes": ["ro"], "rate_limit_rpm": 600}]}), encoding="utf-8")
        os.chmod(tp, 0o600)
        self.auth = ScopedBearerAuth(tp)

    def serve(self, app, auth=None, **kw):
        srv, _ = create_http_servers(app, auth=auth or self.auth, host="127.0.0.1", port=0,
                                     metrics_host=None, metrics_port=None, **kw)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        def stop():
            srv.shutdown()
            srv.server_close()
        self.addCleanup(stop)
        return srv.server_address[1]

    @staticmethod
    def modern_headers(body, token=TOKEN, **over):
        h = {"Authorization": f"Bearer {token}", "Content-Type": "application/json",
             "Accept": "application/json, text/event-stream",
             "MCP-Protocol-Version": MODERN, "Mcp-Method": body["method"]}
        if body["method"] == "tools/call":
            h["Mcp-Name"] = body["params"]["name"]
        h.update(over)
        return {k: v for k, v in h.items() if v is not None}

    def post(self, port, body, headers, path="/mcp/ro"):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("POST", path, body=json.dumps(body), headers=headers)
        r = c.getresponse()
        raw = r.read()
        c.close()
        return r, raw


class TestGuardEventJournal(_HttpBase):
    """v1.2.6: header_mismatch and input_schema_violation (log mode) leave a journal line."""

    def journaled_app(self, **kw):
        app = make_app(**kw)
        lines: list[str] = []
        app.telemetry.journal_sink = lambda _tag, msg: lines.append(msg)
        return app, lines

    def test_header_mismatch_journaled_without_secrets(self):
        app, lines = self.journaled_app()
        port = self.serve(app)
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "inventory", "arguments": {"action": "list"}, **meta()}}
        r, _ = self.post(port, body, self.modern_headers(body, **{"Mcp-Name": "other[x]"}))
        self.assertEqual(r.status, 400)
        garde = [ln for ln in lines if ln.startswith("garde=header_mismatch")]
        self.assertEqual(len(garde), 1, lines)
        ln = garde[0]
        for part in ("entete=Mcp-Name", "recu='other(x)'", "methode=tools/call", "cible=inventory",
                     f"version_meta={MODERN}"):
            self.assertIn(part, ln)
        self.assertNotIn(TOKEN, ln)
        self.assertNotIn("verbe=", ln)  # must not be counted as a call or a REFUSE
        self.assertEqual(ln.count("["), 1)
        self.assertEqual(ln.count("]"), 1)

    def test_schema_violation_journaled_in_log_mode_only(self):
        app, lines = self.journaled_app(input_validation="log")
        rpc(app, "tools/call", {"name": "inventory", "arguments": {"action": "drop"}})
        garde = [ln for ln in lines if ln.startswith("garde=input_schema_violation")]
        self.assertEqual(len(garde), 1, lines)
        self.assertIn("outil=inventory mode=log", garde[0])
        self.assertIn("must be one of", garde[0])

        strict, lines2 = self.journaled_app(input_validation="strict")
        rpc(strict, "tools/call", {"name": "inventory", "arguments": {"action": "drop"}})
        self.assertFalse([ln for ln in lines2 if ln.startswith("garde=")], lines2)  # strict: REFUSE line already
        self.assertTrue([ln for ln in lines2 if "invalid_input inventory" in ln], lines2)


class TestStreamableHttp(_HttpBase):
    def test_headers_rules_and_methods(self):
        port = self.serve(make_app())
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "inventory", "arguments": {"action": "list"}, **meta()}}
        r, raw = self.post(port, body, self.modern_headers(body))
        self.assertEqual(r.status, 200)
        self.assertEqual(json.loads(raw)["result"]["resultType"], "complete")
        self.assertIsNone(r.getheader("Mcp-Session-Id"))  # stateless: never minted

        for hdr, val in (("MCP-Protocol-Version", "2025-06-18"), ("Mcp-Method", "tools/list"),
                         ("Mcp-Name", "other"), ("Mcp-Name", None), ("Mcp-Method", None)):
            r, raw = self.post(port, body, self.modern_headers(body, **{hdr: val}))
            err = json.loads(raw)["error"]
            self.assertEqual((r.status, err["code"], err["data"]["header"]), (400, -32020, hdr), (hdr, val))

        legacy = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
        base = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
        self.assertEqual(self.post(port, legacy, base)[0].status, 200)
        self.assertEqual(self.post(port, legacy, {**base, "MCP-Protocol-Version": "2025-06-18"})[0].status, 200)
        r, raw = self.post(port, legacy, {**base, "MCP-Protocol-Version": "1999-01-01"})
        self.assertEqual((r.status, json.loads(raw)["error"]["code"]), (400, -32022))
        r, raw = self.post(port, legacy, {**base, "MCP-Protocol-Version": MODERN})
        self.assertEqual((r.status, json.loads(raw)["error"]["code"]), (400, -32602))

        unknown = {"jsonrpc": "2.0", "id": 3, "method": "foo/bar", "params": meta()}
        self.assertEqual(self.post(port, unknown, self.modern_headers(unknown))[0].status, 404)
        for method in ("GET", "DELETE"):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request(method, "/mcp/ro", headers={"Authorization": f"Bearer {TOKEN}"})
            self.assertEqual(c.getresponse().status, 405)
            c.close()

    def test_sse_progress_then_result(self):
        def handler(_a, _i, ctx):
            for i in range(1, 4):
                ctx.report_progress(i, 3, f"step {i} password=hunter2secret")
                time.sleep(0.12)
            return ToolOutcome(verb="inv", args_summary="", raw_text="done\n", exit_code=0,
                               structured_data={"items": ["x"]})

        port = self.serve(make_app(handler=handler, wants_context=True))
        body = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {"name": "inventory", "arguments": {"action": "list"}, **meta(progressToken="tok-1")}}
        r, raw = self.post(port, body, self.modern_headers(body))
        self.assertEqual(r.getheader("Content-Type"), "text/event-stream")
        events = [json.loads(line[6:]) for line in raw.decode().splitlines() if line.startswith("data: ")]
        progress = [e for e in events if e.get("method") == "notifications/progress"]
        self.assertEqual([p["params"]["progress"] for p in progress], [1.0, 2.0, 3.0])
        self.assertEqual(progress[0]["params"]["progressToken"], "tok-1")
        self.assertNotIn("hunter2secret", raw.decode())  # progress messages go through OutputGuard
        self.assertEqual(events[-1]["id"], 7)
        self.assertEqual(events[-1]["result"]["resultType"], "complete")

        # Without progressToken (or without SSE in Accept) the answer stays plain JSON
        plain = {"jsonrpc": "2.0", "id": 8, "method": "tools/call",
                 "params": {"name": "inventory", "arguments": {"action": "list"}, **meta()}}
        r, raw = self.post(port, plain, self.modern_headers(plain))
        self.assertEqual(r.getheader("Content-Type"), "application/json")

    def test_closing_the_stream_cancels_the_call(self):
        finished = threading.Event()
        state = {}

        def handler(_a, _i, ctx):
            for i in range(200):
                if ctx.is_cancelled():
                    state["cancelled_at"] = i
                    break
                ctx.report_progress(i + 1)
                time.sleep(0.02)
            finished.set()
            return ToolOutcome(verb="inv", args_summary="", raw_text="late\n", exit_code=0,
                               structured_data={"items": []})

        app = make_app(handler=handler, wants_context=True)
        with patch.object(ms, "SSE_KEEPALIVE_S", 0.05):
            port = self.serve(app)
            body = {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                    "params": {"name": "inventory", "arguments": {"action": "list"}, **meta(progressToken=1)}}
            sock = socket.create_connection(("127.0.0.1", port))
            payload = json.dumps(body).encode()
            head = "".join(f"{k}: {v}\r\n" for k, v in self.modern_headers(body).items())
            sock.sendall(f"POST /mcp/ro HTTP/1.1\r\nHost: x\r\n{head}Content-Length: {len(payload)}\r\n\r\n".encode()
                         + payload)
            sock.recv(4096)  # headers + first events
            sock.close()  # client goes away = cancellation (2026-07-28)
            self.assertTrue(finished.wait(5))
        self.assertIn("cancelled_at", state)
        self.assertLess(state["cancelled_at"], 200)
        self.assertIn('status="cancelled"', app.telemetry.render_prometheus())


class TestStdio(unittest.TestCase):
    def test_stdio_order_progress_and_cancel(self):
        started = threading.Event()

        def handler(args, _i, ctx):
            if args.get("action") == "show":
                started.set()
                for _ in range(300):
                    if ctx.is_cancelled():
                        break
                    time.sleep(0.01)
            ctx.report_progress(1, 1)
            return ToolOutcome(verb="inv", args_summary="", raw_text="ok\n", exit_code=0,
                               structured_data={"items": []})

        app = make_app(handler=handler, wants_context=True)
        r_in, w_in = os.pipe()
        out = io.StringIO()
        reader = os.fdopen(r_in, "r")
        th = threading.Thread(target=serve_stdio, kwargs={"app": app, "stdin": reader, "stdout": out}, daemon=True)
        th.start()
        with os.fdopen(w_in, "w") as w:
            def send(obj):
                w.write(json.dumps(obj) + "\n")
                w.flush()
            send({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                  "params": {"name": "inventory", "arguments": {"action": "show"}, "_meta": {"progressToken": "p"}}})
            self.assertTrue(started.wait(3))
            send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1, "reason": "user"}})
            w.write("{not json\n")
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                  "params": {"name": "inventory", "arguments": {"action": "list"}, "_meta": {"progressToken": "q"}}})
        th.join(5)
        msgs = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertNotIn(1, [m.get("id") for m in msgs])  # cancelled: no response
        self.assertEqual(msgs[0]["error"]["code"], -32700)  # order kept: parse error before request 2
        self.assertEqual(msgs[1]["method"], "notifications/progress")
        self.assertEqual(msgs[-1]["id"], 2)


class _FakeAS(BaseHTTPRequestHandler):
    tokens: dict = {}
    calls: list = []

    def log_message(self, *_a):
        return

    def do_POST(self):
        from urllib.parse import parse_qs
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        _FakeAS.calls.append((self.headers.get("Authorization"), body))
        tok = parse_qs(body).get("token", [""])[0]
        data = json.dumps(_FakeAS.tokens.get(tok, {"active": False})).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class TestOAuth(_HttpBase):
    RES = "http://127.0.0.1:1"

    def test_protected_resource_metadata_and_challenges(self):
        prm = ProtectedResourceMetadata(resource="https://mcp.client.fr/", authorization_servers=("https://login.client.fr",),
                                        scope_prefix="mcp:", resource_name="ERP MCP")
        with self.assertRaises(ValueError):
            ProtectedResourceMetadata(resource="http://mcp.client.fr", authorization_servers=("https://a",))
        with self.assertRaises(ValueError):
            ProtectedResourceMetadata(resource="https://mcp.client.fr", authorization_servers=())
        self.assertEqual(prm.metadata_url("/mcp/ro"), "https://mcp.client.fr/.well-known/oauth-protected-resource/mcp/ro")
        port = self.serve(make_app(), resource_metadata=prm)
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("GET", "/.well-known/oauth-protected-resource/mcp/ro")
        r = c.getresponse()
        doc = json.loads(r.read())
        self.assertEqual(r.status, 200)
        self.assertEqual(doc["resource"], "https://mcp.client.fr/mcp/ro")
        self.assertEqual(doc["scopes_supported"], ["mcp:ro"])
        self.assertEqual(doc["bearer_methods_supported"], ["header"])
        c.request("GET", "/.well-known/oauth-protected-resource")
        self.assertEqual(json.loads(c.getresponse().read())["resource"], "https://mcp.client.fr")
        c.close()

        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        r, _ = self.post(port, body, {"Content-Type": "application/json"})
        self.assertEqual(r.status, 401)
        self.assertEqual(r.getheader("WWW-Authenticate"),
                         'Bearer scope="mcp:ro", resource_metadata="https://mcp.client.fr/.well-known/oauth-protected-resource/mcp/ro"')
        tp = Path(self.tmp.name) / "ops.json"
        ops_tok = "dwmg_ops_only_token_1234567890abcd"
        tp.write_text(json.dumps({"clients": [{"client_id": "o", "sha256": hashlib.sha256(ops_tok.encode()).hexdigest(),
                                               "scopes": ["ops"]}]}), encoding="utf-8")
        os.chmod(tp, 0o600)
        port2 = self.serve(make_app(), auth=ScopedBearerAuth(tp), resource_metadata=prm)
        r, _ = self.post(port2, body, {"Authorization": f"Bearer {ops_tok}", "Content-Type": "application/json"})
        self.assertEqual(r.status, 403)
        self.assertIn('error="insufficient_scope"', r.getheader("WWW-Authenticate"))
        self.assertIn('scope="mcp:ro"', r.getheader("WWW-Authenticate"))

    def test_introspection_audience_expiry_scopes_and_cache(self):
        srv = HTTPServer(("127.0.0.1", 0), _FakeAS)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{srv.server_address[1]}/introspect"
        now = time.time()
        aud = "https://mcp.client.fr"
        good, other_aud, expired, noscope = ("tok-good-" + "a" * 20, "tok-other-" + "b" * 20,
                                             "tok-expired-" + "c" * 20, "tok-noscope-" + "d" * 20)
        _FakeAS.tokens = {
            good: {"active": True, "aud": [aud], "scope": "mcp:ro openid", "client_id": "erp-agent",
                   "exp": now + 600, "iss": "https://login.client.fr"},
            other_aud: {"active": True, "aud": "https://other.example", "scope": "mcp:ro", "exp": now + 600},
            expired: {"active": True, "aud": aud, "scope": "mcp:ro", "exp": now - 1},
            noscope: {"active": True, "aud": aud, "scope": "openid", "exp": now + 600},
        }
        _FakeAS.calls = []
        with self.assertRaises(ValueError):
            IntrospectionVerifier("http://as.example/introspect", client_id="rs", client_secret="s", audiences=(aud,))
        with self.assertRaises(ValueError):
            IntrospectionVerifier(url, client_id="rs", client_secret="s", audiences=(), allow_insecure_loopback=True)
        v = IntrospectionVerifier(url, client_id="rs", client_secret="s3cr3t", audiences=(aud,), scope_prefix="mcp:",
                                  expected_issuer="https://login.client.fr", allow_insecure_loopback=True)
        ident = v.authenticate_header(f"Bearer {good}")
        self.assertEqual((ident.client_id, ident.scopes), ("oauth:erp-agent", frozenset({"ro"})))
        self.assertTrue(_FakeAS.calls[0][0].startswith("Basic "))
        for tok in (other_aud, expired, noscope, "tok-unknown-" + "e" * 20):
            self.assertIsNone(v.authenticate_header(f"Bearer {tok}"), tok)
        n = len(_FakeAS.calls)
        v.authenticate_header(f"Bearer {good}")
        v.authenticate_header(f"Bearer {other_aud}")
        self.assertEqual(len(_FakeAS.calls), n)  # positive and negative results cached

        chained = ChainedVerifier(self.auth, v)
        self.assertEqual(chained.authenticate_header(f"Bearer {TOKEN}").client_id, "c1")
        self.assertEqual(chained.authenticate_header(f"Bearer {good}").client_id, "oauth:erp-agent")
        port = self.serve(make_app(), auth=chained)
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        self.assertEqual(self.post(port, body, {"Authorization": f"Bearer {good}"})[0].status, 200)
        self.assertEqual(self.post(port, body, {"Authorization": f"Bearer {other_aud}"})[0].status, 401)

        srv.shutdown()
        down = IntrospectionVerifier(url, client_id="rs", client_secret="s", audiences=(aud,), allow_insecure_loopback=True,
                                     timeout_s=1)
        self.assertIsNone(down.authenticate_header(f"Bearer {good}"))  # AS unreachable -> fail closed


if __name__ == "__main__":
    unittest.main()
