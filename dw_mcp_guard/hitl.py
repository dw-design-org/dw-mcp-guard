"""Pluggable Human-in-the-Loop (HITL) adapter contract for out-of-band approvals."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request


@dataclass(frozen=True)
class HitlRequest:
    """Approval request emitted by an MCP tool without granting execution privilege."""

    action: str
    target: str | None
    requester: str
    summary: str
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class HitlReceipt:
    """Opaque reference and status returned to the requesting agent."""

    ref: str
    status: str
    message: str
    expires_in_s: int = 600


class HitlAdapter(ABC):
    """Abstract out-of-band human approval backend (Home Assistant, Teams, Slack, ITSM...)."""

    @abstractmethod
    def request_approval(self, req: HitlRequest) -> HitlReceipt:
        """Create an approval request and return an opaque reference."""

    @abstractmethod
    def check_status(self, ref: str) -> HitlReceipt:
        """Read the current approval/execution state of an opaque reference."""


class DenyAllHitlAdapter(HitlAdapter):
    """Strict read-only adapter used when mutations are disabled (Phase 1 POC)."""

    def request_approval(self, req: HitlRequest) -> HitlReceipt:
        raise PermissionError(f"Mutations désactivées en mode lecture seule ({req.action}).")

    def check_status(self, ref: str) -> HitlReceipt:
        raise PermissionError(f"Suivi HITL désactivé en mode lecture seule ({ref}).")


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_HEADER_BAD = re.compile(r"[\r\n\x00]")
_REF_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
MAX_EXPIRES_S = 7 * 24 * 3600
TEMPLATES = ("generic", "slack", "teams")
SIGNATURE_HEADER = "X-DW-Signature"
TIMESTAMP_HEADER = "X-DW-Timestamp"


def _validate_url(url: str, *, allow_insecure_loopback: bool) -> str:
    """HTTPS only. Plain HTTP is accepted solely for a loopback host and only when explicitly allowed."""
    parsed = urllib.parse.urlparse(str(url or "").strip())
    if not parsed.netloc or parsed.username or parsed.password:
        raise ValueError("URL HITL invalide (hôte requis, identifiants dans l'URL interdits)")
    if parsed.scheme == "https":
        return parsed.geturl()
    if parsed.scheme == "http" and allow_insecure_loopback and (parsed.hostname or "") in _LOOPBACK_HOSTS:
        return parsed.geturl()
    raise ValueError(f"URL HITL refusée (https requis) : {parsed.scheme}://{parsed.hostname or ''}")


def _safe_int(value: object, default: int, lo: int = 0, hi: int = MAX_EXPIRES_S) -> int:
    try:
        return max(lo, min(hi, int(value)))  # type: ignore[call-overload]
    except (TypeError, ValueError, OverflowError):
        return default


def sign_payload(secret: bytes, timestamp: str, method: str, path: str, body: bytes) -> str:
    """HMAC-SHA256 over ``timestamp.METHOD.path.body`` (the receiver recomputes and compares in constant time)."""
    mac = hmac.new(secret, f"{timestamp}.{method.upper()}.{path}.".encode("utf-8") + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def verify_signature(secret: bytes, timestamp: str, method: str, path: str, body: bytes, signature: str,
                     *, max_skew_s: int = 300, now: float | None = None) -> bool:
    """Receiver-side helper: valid HMAC and timestamp within ``max_skew_s`` (anti-replay)."""
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs((time.time() if now is None else now) - ts) > max_skew_s:
        return False
    return hmac.compare_digest(sign_payload(secret, timestamp, method, path, body), str(signature or ""))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a, **_kw):  # noqa: ANN002, ANN003
        return None  # a 3xx surfaces as HTTPError: approvals never follow a redirect


def _render(template: str, req: HitlRequest, ref: str) -> dict:
    target = req.target or "—"
    if template == "slack":
        text = f"*Validation requise* · `{req.action}` sur `{target}`\n{req.summary}\nDemandeur : {req.requester} · Réf. `{ref}`"
        return {"text": text, "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]}
    if template == "teams":
        return {
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {"type": "TextBlock", "weight": "Bolder", "size": "Medium", "text": "Validation requise"},
                        {"type": "FactSet", "facts": [
                            {"title": "Action", "value": req.action},
                            {"title": "Cible", "value": target},
                            {"title": "Demandeur", "value": req.requester},
                            {"title": "Réf.", "value": ref},
                        ]},
                        {"type": "TextBlock", "wrap": True, "text": req.summary},
                    ],
                },
            }],
        }
    return {
        "ref": ref,
        "action": req.action,
        "target": req.target,
        "requester": req.requester,
        "summary": req.summary,
        "metadata": dict(req.metadata),
    }


class WebhookHitlAdapter(HitlAdapter):
    """Out-of-band HTTPS webhook HITL adapter for Teams, Slack, n8n, or ITSM workflows.

    Hardening: HTTPS only (loopback HTTP only with ``allow_insecure_loopback``), redirects refused,
    no credentials in URLs, header values validated, response size capped, numeric fields clamped,
    exception details never echoed, and optional HMAC-SHA256 request signing (``hmac_secret``) with
    ``X-DW-Timestamp`` / ``X-DW-Signature`` headers (see ``verify_signature``).

    ``template``: ``generic`` (JSON contract: the endpoint answers ``{"ref", "status", "message"}``),
    ``slack`` (Incoming Webhook text/blocks) or ``teams`` (Adaptive Card). For ``slack``/``teams`` the
    reference is generated locally and shown in the message; approval status then comes from
    ``status_url`` (your workflow), never from the chat webhook.
    """

    def __init__(
        self,
        request_url: str,
        *,
        status_url: str | None = None,
        headers: dict[str, str] | None = None,
        timeout_s: float = 15.0,
        hmac_secret: bytes | str | None = None,
        template: str = "generic",
        allow_insecure_loopback: bool = False,
        max_response_bytes: int = 65_536,
    ) -> None:
        self.request_url = _validate_url(request_url, allow_insecure_loopback=allow_insecure_loopback)
        self.status_url = (
            _validate_url(status_url, allow_insecure_loopback=allow_insecure_loopback) if status_url else None
        )
        self.headers = {}
        for k, v in dict(headers or {}).items():
            if _HEADER_BAD.search(str(k)) or _HEADER_BAD.search(str(v)) or not str(k).strip():
                raise ValueError("En-tête HITL invalide (CR/LF/NUL interdits)")
            self.headers[str(k)] = str(v)
        if template not in TEMPLATES:
            raise ValueError(f"template HITL inconnu : {template!r} (attendu : {', '.join(TEMPLATES)})")
        self.template = template
        if isinstance(hmac_secret, str):
            hmac_secret = hmac_secret.encode("utf-8")
        if hmac_secret is not None and len(hmac_secret) < 16:
            raise ValueError("hmac_secret trop court (16 octets minimum)")
        self._hmac_secret = hmac_secret
        self.timeout_s = max(1.0, min(60.0, float(timeout_s)))
        self.max_response_bytes = max(1_024, int(max_response_bytes))
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def _call_json(self, url: str, method: str, payload: dict | None = None) -> tuple[int, dict]:
        hdrs = {"Accept": "application/json", **self.headers}
        body = b""
        if payload is not None:
            hdrs["Content-Type"] = "application/json"
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if self._hmac_secret is not None:
            ts = str(int(time.time()))
            parsed = urllib.parse.urlparse(url)
            path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            hdrs[TIMESTAMP_HEADER] = ts
            hdrs[SIGNATURE_HEADER] = sign_payload(self._hmac_secret, ts, method, path, body)
        req = urllib.request.Request(url, data=body if payload is not None else None, headers=hdrs, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                raw = resp.read(self.max_response_bytes + 1)
                if len(raw) > self.max_response_bytes:
                    return 0, {"message": "Réponse HITL trop volumineuse"}
                text = raw.decode("utf-8", errors="replace")
                try:
                    data = json.loads(text) if text.strip() else {}
                except ValueError:
                    data = {}
                return resp.status, (data if isinstance(data, dict) else {})
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                return exc.code, {"message": "Redirection HITL refusée"}
            return exc.code, {"message": f"HTTP {exc.code}"}
        except Exception as exc:  # noqa: BLE001 - never echo details (may contain URL/token fragments)
            return 0, {"message": f"Webhook HITL injoignable ({type(exc).__name__})"}

    @staticmethod
    def _clean(value: object, default: str = "", limit: int = 500) -> str:
        text = str(value if value is not None else default)
        return _HEADER_BAD.sub(" ", text)[:limit]

    def request_approval(self, req: HitlRequest) -> HitlReceipt:
        local_ref = "hitl-" + secrets.token_hex(8)
        code, data = self._call_json(self.request_url, "POST", _render(self.template, req, local_ref))
        if code < 200 or code >= 300:
            return HitlReceipt(ref="", status="error", message=self._clean(data.get("message"), "Webhook HITL indisponible"))
        if self.template != "generic":
            return HitlReceipt(ref=local_ref, status="pending", message=f"Validation envoyée (Réf. {local_ref})")
        ref = str(data.get("ref") or "").strip()
        if ref and not _REF_RE.match(ref):
            return HitlReceipt(ref="", status="error", message="Référence HITL invalide")
        status = self._clean(data.get("status") or ("pending" if ref else "error"), limit=32).strip()
        msg = self._clean(data.get("message") or (f"Validation envoyée (Réf. {ref})" if ref else "Réponse HITL invalide"))
        return HitlReceipt(ref=ref, status=status, message=msg, expires_in_s=_safe_int(data.get("expires_in_s"), 600))

    def check_status(self, ref: str) -> HitlReceipt:
        if not self.status_url:
            return HitlReceipt(ref=ref, status="error", message="URL de suivi HITL non configurée.")
        ref = str(ref or "").strip()
        if not _REF_RE.match(ref):
            return HitlReceipt(ref="", status="error", message="Référence HITL invalide")
        safe_ref = urllib.parse.quote(ref, safe="")
        url = (
            self.status_url.replace("{ref}", safe_ref)
            if "{ref}" in self.status_url
            else f"{self.status_url}{'&' if '?' in self.status_url else '?'}ref={safe_ref}"
        )
        code, data = self._call_json(url, "GET")
        if code < 200 or code >= 300:
            return HitlReceipt(ref=ref, status="error", message=self._clean(data.get("message"), "Suivi HITL indisponible"))
        got = str(data.get("ref") or ref)
        return HitlReceipt(
            ref=got if _REF_RE.match(got) else ref,
            status=self._clean(data.get("status") or "pending", limit=32),
            message=self._clean(data.get("message")),
            expires_in_s=_safe_int(data.get("expires_in_s"), 600),
        )
