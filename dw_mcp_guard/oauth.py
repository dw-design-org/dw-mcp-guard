"""OAuth 2.1 resource-server pieces for MCP over HTTP (stdlib only).

- ``ProtectedResourceMetadata``: RFC 9728 document served at ``/.well-known/oauth-protected-resource[/<path>]``
  plus the ``WWW-Authenticate`` challenges MCP clients use to discover the authorization server.
- ``IntrospectionVerifier``: validates opaque or JWT access tokens through RFC 7662 token introspection at the
  authorization server (no local crypto needed), enforcing audience binding (RFC 8707), expiry, issuer and
  scopes. Results are cached briefly and the cache is bounded.
- ``ChainedVerifier``: accept static hashed tokens (``ScopedBearerAuth``) and OAuth tokens side by side.

Local JWT signature verification is deliberately not implemented (no RSA/EC in the stdlib): plug any object
exposing ``authenticate_header(header) -> ClientIdentity | None`` instead.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from dataclasses import dataclass, field
import hashlib
import json
import re
import threading
import time
from typing import Any, Protocol
import urllib.error
import urllib.parse
import urllib.request

from dw_mcp_guard.auth import VALID_RESPONSE_MODES, ClientIdentity

WELL_KNOWN = "/.well-known/oauth-protected-resource"
_LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})
_CID_RE = re.compile(r"[^A-Za-z0-9_.:@-]")
_QUOTE_BAD = re.compile(r'["\\\r\n]')


class TokenVerifier(Protocol):
    def authenticate_header(self, auth_header: str | None) -> ClientIdentity | None: ...


def _https_url(url: str, *, allow_insecure_loopback: bool, what: str) -> str:
    parsed = urllib.parse.urlparse(str(url or "").strip())
    if not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError(f"{what}: absolute URL without credentials, query or fragment required")
    if parsed.scheme == "https" or (
        parsed.scheme == "http" and allow_insecure_loopback and (parsed.hostname or "") in _LOOPBACK
    ):
        return parsed.geturl()
    raise ValueError(f"{what}: https required")


@dataclass(frozen=True)
class ProtectedResourceMetadata:
    """RFC 9728 metadata. ``resource`` is the canonical server URL (no trailing slash), e.g.
    ``https://mcp.client.fr``; each MCP route (``/mcp/ro``) is published as ``resource + route``.

    ``scope_prefix`` maps internal scopes to OAuth scopes (``"mcp:"`` -> ``ro`` is advertised as ``mcp:ro``).
    """

    resource: str
    authorization_servers: tuple[str, ...]
    scope_prefix: str = ""
    resource_name: str | None = None
    resource_documentation: str | None = None
    allow_insecure_loopback: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        res = _https_url(self.resource, allow_insecure_loopback=self.allow_insecure_loopback, what="resource")
        object.__setattr__(self, "resource", res.rstrip("/"))
        servers = tuple(
            _https_url(a, allow_insecure_loopback=self.allow_insecure_loopback, what="authorization_servers")
            for a in self.authorization_servers
        )
        if not servers:
            raise ValueError("authorization_servers must not be empty")
        object.__setattr__(self, "authorization_servers", servers)
        if _QUOTE_BAD.search(self.scope_prefix):
            raise ValueError("scope_prefix contains forbidden characters")

    def resource_for(self, route: str | None) -> str:
        return self.resource + (route or "")

    def metadata_url(self, route: str | None) -> str:
        parsed = urllib.parse.urlparse(self.resource)
        return f"{parsed.scheme}://{parsed.netloc}{WELL_KNOWN}{parsed.path}{route or ''}"

    def oauth_scope(self, internal_scope: str) -> str:
        return f"{self.scope_prefix}{internal_scope}"

    def document(self, route: str | None, internal_scopes: list[str]) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "resource": self.resource_for(route),
            "authorization_servers": list(self.authorization_servers),
            "scopes_supported": sorted({self.oauth_scope(s) for s in internal_scopes}),
            "bearer_methods_supported": ["header"],
        }
        if self.resource_name:
            doc["resource_name"] = self.resource_name
        if self.resource_documentation:
            doc["resource_documentation"] = self.resource_documentation
        doc.update(self.extra)
        return doc

    def challenge(self, route: str | None, internal_scope: str | None, *, insufficient: bool = False) -> str:
        parts = []
        if insufficient:
            parts += ['error="insufficient_scope"', 'error_description="Insufficient scope for this endpoint"']
        if internal_scope:
            parts.append(f'scope="{self.oauth_scope(internal_scope)}"')
        parts.append(f'resource_metadata="{self.metadata_url(route)}"')
        return "Bearer " + ", ".join(parts)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a, **_kw):  # noqa: ANN002, ANN003
        return None


class IntrospectionVerifier:
    """RFC 7662 introspection-backed verifier with RFC 8707 audience binding.

    A token is accepted only if the AS says ``active: true``, its ``aud`` contains one of ``audiences``
    (typically ``ProtectedResourceMetadata.resource`` and/or the route URLs), it is not expired, its ``iss``
    matches ``expected_issuer`` when set, and at least one OAuth scope maps to an internal scope.
    Tokens never leave this process except towards the configured introspection endpoint (HTTPS).
    """

    def __init__(
        self,
        introspection_url: str,
        *,
        client_id: str,
        client_secret: str,
        audiences: tuple[str, ...],
        scope_prefix: str = "",
        expected_issuer: str | None = None,
        response_mode: str = "dual",
        rate_limit_rpm: int = 60,
        cache_ttl_s: float = 60.0,
        negative_ttl_s: float = 10.0,
        cache_size: int = 1024,
        timeout_s: float = 5.0,
        allow_insecure_loopback: bool = False,
    ) -> None:
        self.url = _https_url(introspection_url, allow_insecure_loopback=allow_insecure_loopback,
                              what="introspection_url")
        if not audiences:
            raise ValueError("audiences must not be empty (RFC 8707 audience binding is mandatory)")
        self.audiences = frozenset(a.rstrip("/") for a in audiences)
        self.scope_prefix = scope_prefix
        self.expected_issuer = expected_issuer
        self.response_mode = response_mode if response_mode in VALID_RESPONSE_MODES else "dual"
        self.rate_limit_rpm = max(1, min(600, int(rate_limit_rpm)))
        self.cache_ttl_s = max(0.0, float(cache_ttl_s))
        self.negative_ttl_s = max(0.0, float(negative_ttl_s))
        self.cache_size = max(16, int(cache_size))
        self.timeout_s = max(1.0, min(30.0, float(timeout_s)))
        basic = base64.b64encode(
            f"{urllib.parse.quote(client_id, safe='')}:{urllib.parse.quote(client_secret, safe='')}".encode()
        ).decode()
        self._auth_header = f"Basic {basic}"
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        self._lock = threading.Lock()
        self._cache: OrderedDict[str, tuple[float, ClientIdentity | None]] = OrderedDict()

    def _introspect(self, token: str) -> dict[str, Any] | None:
        body = urllib.parse.urlencode({"token": token, "token_type_hint": "access_token"}).encode()
        req = urllib.request.Request(self.url, data=body, method="POST", headers={
            "Authorization": self._auth_header,
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        })
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                raw = resp.read(65_537)
                if len(raw) > 65_536 or resp.status != 200:
                    return None
                data = json.loads(raw.decode("utf-8"))
                return data if isinstance(data, dict) else None
        except (urllib.error.URLError, OSError, ValueError):
            return None

    def _identity(self, data: dict[str, Any], now: float) -> tuple[ClientIdentity | None, float]:
        if data.get("active") is not True:
            return None, 0.0
        aud = data.get("aud")
        auds = {aud} if isinstance(aud, str) else set(aud) if isinstance(aud, list) else set()
        if not {str(a).rstrip("/") for a in auds} & self.audiences:
            return None, 0.0  # token minted for another resource: never accepted (no token passthrough)
        if self.expected_issuer is not None and data.get("iss") != self.expected_issuer:
            return None, 0.0
        exp = data.get("exp")
        if exp is not None:
            if not isinstance(exp, (int, float)) or isinstance(exp, bool) or exp <= now:
                return None, 0.0
        nbf = data.get("nbf")
        if isinstance(nbf, (int, float)) and not isinstance(nbf, bool) and nbf > now:
            return None, 0.0
        scopes = set()
        for sc in str(data.get("scope") or "").split():
            if sc.startswith(self.scope_prefix) and len(sc) > len(self.scope_prefix):
                scopes.add(sc[len(self.scope_prefix):])
        if not scopes:
            return None, 0.0
        who = str(data.get("client_id") or data.get("sub") or "unknown")
        ident = ClientIdentity(
            client_id="oauth:" + (_CID_RE.sub("_", who)[:48] or "unknown"),
            scopes=frozenset(scopes),
            response_mode=self.response_mode,
            rate_limit_rpm=self.rate_limit_rpm,
            expires_at=float(exp) if exp is not None else None,
        )
        ttl = self.cache_ttl_s if exp is None else min(self.cache_ttl_s, float(exp) - now)
        return ident, max(0.0, ttl)

    def authenticate_header(self, auth_header: str | None) -> ClientIdentity | None:
        if not auth_header:
            return None
        parts = auth_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        token = parts[1].strip()
        if len(token) < 16 or len(token) > 4096:
            return None
        key = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now_m, now = time.monotonic(), time.time()
        with self._lock:
            hit = self._cache.get(key)
            if hit is not None and hit[0] > now_m:
                ident = hit[1]
                if ident is None or ident.expires_at is None or ident.expires_at > now:
                    return ident
        data = self._introspect(token)
        if data is None:
            return None  # AS unreachable: fail closed, not cached
        ident, ttl = self._identity(data, now)
        with self._lock:
            self._cache[key] = (now_m + (ttl if ident is not None else self.negative_ttl_s), ident)
            self._cache.move_to_end(key)
            while len(self._cache) > self.cache_size:
                self._cache.popitem(last=False)
        return ident


class ChainedVerifier:
    """First verifier that authenticates the header wins (e.g. static hashed tokens, then OAuth)."""

    def __init__(self, *verifiers: TokenVerifier) -> None:
        if not verifiers:
            raise ValueError("at least one verifier required")
        self.verifiers = verifiers

    def authenticate_header(self, auth_header: str | None) -> ClientIdentity | None:
        for v in self.verifiers:
            ident = v.authenticate_header(auth_header)
            if ident is not None:
                return ident
        return None
