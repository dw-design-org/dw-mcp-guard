#!/usr/bin/env python3
"""Reference PME deployment of dw-mcp-guard (see BLUEPRINT-PME.md).

Two profiles on one HTTPS listener:
  /mcp/ro   read-only ERP tools (``erp_status``: outputSchema + progress over SSE)
  /mcp/ops  mutations only through out-of-band human approval (``erp_restart`` -> WebhookHitlAdapter)

The "ERP" here is simulated: replace the handlers with the client's real connectors.

  python3 examples/pme_server.py --tokens /etc/dw-mcp/tokens.json \\
      --tls-cert /etc/dw-mcp/cert.pem --tls-key /etc/dw-mcp/key.pem \\
      --hitl-url https://n8n.client.fr/webhook/approval --hitl-secret-file /etc/dw-mcp/hitl.key \\
      --resource https://mcp.client.fr --authorization-server https://login.client.fr
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dw_mcp_guard import (  # noqa: E402
    MESSAGES_FR,
    GuardedMcpApp,
    GuardPolicy,
    GuardTelemetry,
    HitlRequest,
    OutputGuard,
    ProtectedResourceMetadata,
    ScopedBearerAuth,
    ToolDef,
    ToolOutcome,
    WebhookHitlAdapter,
)
from dw_mcp_guard.mcp_server import build_tls_context, serve_http  # noqa: E402

SERVICES = ("erp", "crm", "paie")

PME_POLICY = GuardPolicy(
    raw_verbs=frozenset({"erp-logs"}),
    operator_label="l'équipe IT",
    agent_names=("Atlas",),
    messages=MESSAGES_FR,
    error_prefixes=("ERREUR",),
    action_arg_keys=("action",),
    target_arg_keys=("service",),
    enable_pii_redaction=True,
)


def build_app(hitl: WebhookHitlAdapter | None) -> GuardedMcpApp:
    def erp_status(args, _ident, ctx):
        services = [args["service"]] if args.get("service") else list(SERVICES)
        rows = []
        for i, svc in enumerate(services, 1):
            if ctx.is_cancelled():
                break
            time.sleep(0.05)  # simulated connector latency
            rows.append({"service": svc, "state": "up", "last_log": f"{svc}: connexion db_password=Pme2026Secret!"})
            ctx.report_progress(i, len(services), f"{svc} vérifié")
        text = "\n".join(f"{r['service']}: {r['state']}" for r in rows) + "\n"
        return ToolOutcome(verb="erp-status", args_summary=",".join(services), raw_text=text, exit_code=0,
                           structured_data={"services": rows})

    def erp_restart(args, ident):
        if hitl is None:
            return ToolOutcome(verb="erp-restart", args_summary="", raw_text="ERREUR : validation humaine non configurée\n",
                               exit_code=1, is_error=True)
        receipt = hitl.request_approval(HitlRequest(
            action="restart", target=args["service"], requester=ident.client_id,
            summary=f"Redémarrage de {args['service']} demandé par l'agent",
        ))
        if receipt.status == "error":
            return ToolOutcome(verb="erp-restart", args_summary=args["service"],
                               raw_text=f"ERREUR : {receipt.message}\n", exit_code=1, is_error=True)
        return ToolOutcome(verb="erp-restart", args_summary=args["service"],
                           raw_text=f"Demande envoyée à l'équipe IT (réf. {receipt.ref}). Rien n'est exécuté sans validation.\n",
                           exit_code=0, hitl_ref=receipt.ref, structured_data={"ref": receipt.ref, "status": receipt.status})

    service = {"type": "string", "enum": list(SERVICES)}
    tools = [
        ToolDef(
            name="erp_status", description="État des services métier (lecture seule).",
            input_schema={"type": "object", "properties": {"service": service}, "additionalProperties": False},
            output_schema={"type": "object", "required": ["services"], "properties": {"services": {
                "type": "array", "items": {"type": "object", "required": ["service", "state"], "properties": {
                    "service": {"type": "string"}, "state": {"type": "string", "enum": ["up", "down"]},
                    "last_log": {"type": "string"}}}}}},
            scopes=frozenset({"ro"}), handler=erp_status, wants_context=True,
            annotations={"readOnlyHint": True, "openWorldHint": False},
        ),
        ToolDef(
            name="erp_restart", description="Demande le redémarrage d'un service (validation humaine obligatoire).",
            input_schema={"type": "object", "properties": {"service": service}, "required": ["service"],
                          "additionalProperties": False},
            scopes=frozenset({"ops"}), handler=erp_restart,
            annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False},
        ),
    ]
    return GuardedMcpApp(
        server_name="pme-mcp", tools=tools, output_guard=OutputGuard(PME_POLICY),
        telemetry=GuardTelemetry(server_name="pme-mcp", journal_tag="pme-mcp"),
        route_scopes={"/mcp/ro": "ro", "/mcp/ops": "ops"},
        instructions="Outils ERP de la PME. Les mutations passent par une validation humaine de l'équipe IT.",
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tokens", required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--metrics-port", type=int, default=9466)
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    ap.add_argument("--hitl-url")
    ap.add_argument("--hitl-secret-file", help="HMAC key file (never on the command line)")
    ap.add_argument("--hitl-template", default="generic", choices=("generic", "slack", "teams"))
    ap.add_argument("--hitl-insecure-loopback", action="store_true", help="tests only: plain HTTP webhook on 127.0.0.1")
    ap.add_argument("--resource", help="canonical public URL, enables OAuth protected resource metadata")
    ap.add_argument("--authorization-server", action="append", default=[])
    args = ap.parse_args(argv)

    if not args.tls_cert and args.host not in ("127.0.0.1", "::1"):
        ap.error("TLS is mandatory outside loopback (Bearer tokens never travel in clear)")
    hitl = None
    if args.hitl_url:
        secret = Path(args.hitl_secret_file).read_bytes().strip() if args.hitl_secret_file else None
        hitl = WebhookHitlAdapter(args.hitl_url, hmac_secret=secret, template=args.hitl_template,
                                  allow_insecure_loopback=args.hitl_insecure_loopback)
    prm = None
    if args.resource:
        prm = ProtectedResourceMetadata(resource=args.resource, authorization_servers=tuple(args.authorization_server),
                                        scope_prefix="mcp:", resource_name="MCP PME")
    serve_http(
        build_app(hitl), auth=ScopedBearerAuth(args.tokens), host=args.host, port=args.port,
        metrics_host="127.0.0.1", metrics_port=args.metrics_port,
        ssl_context=build_tls_context(args.tls_cert, args.tls_key) if args.tls_cert else None,
        resource_metadata=prm,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
