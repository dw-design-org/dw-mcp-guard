"""Scoped Bearer authentication (SHA-256 hashed tokens) and sliding-window rate limiter."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import os
import stat
import threading
import time

VALID_RESPONSE_MODES = frozenset({"dual", "text-only"})
MAX_ROTATION_GRACE_S = 30 * 24 * 3600
_HEX = frozenset("0123456789abcdef")


def _valid_digest(digest: str) -> bool:
    return len(digest) == 64 and all(c in _HEX for c in digest)


def _parse_instant(value: object) -> float | None:
    """ISO 8601 (``2027-01-31T00:00:00Z``; naive = UTC) or epoch seconds -> epoch float. Raises ValueError."""
    if isinstance(value, bool):
        raise ValueError("invalid instant")
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def rotate_client_entry(entry: dict, new_sha256: str, *, grace_s: int = 7 * 24 * 3600,
                        now: float | None = None) -> dict:
    """Soft rotation of one tokens-file entry: the new digest becomes current, the old one stays valid
    for ``grace_s`` seconds (max 30 days) under ``previous``. Expired previous digests are dropped."""
    new_sha256 = str(new_sha256).strip().lower()
    if not _valid_digest(new_sha256):
        raise ValueError("new_sha256 must be a 64-char hex SHA-256 digest")
    grace_s = max(0, min(MAX_ROTATION_GRACE_S, int(grace_s)))
    now = time.time() if now is None else now
    out = dict(entry)
    keep = []
    for prev in entry.get("previous") or []:
        try:
            if isinstance(prev, dict) and _parse_instant(prev.get("valid_until")) > now:
                keep.append(dict(prev))
        except (TypeError, ValueError):
            continue
    old = str(entry.get("sha256") or "").strip().lower()
    if _valid_digest(old) and old != new_sha256 and grace_s:
        keep.append({"sha256": old, "valid_until": _iso(now + grace_s)})
    out["sha256"] = new_sha256
    out["previous"] = keep
    return out


@dataclass(frozen=True)
class ClientIdentity:
    """Authenticated MCP client identity and authorization scopes."""

    client_id: str
    scopes: frozenset[str]
    response_mode: str = "dual"
    rate_limit_rpm: int = 60
    expires_at: float | None = None  # epoch seconds of the client's hard expiry (None = no expiry)


class ScopedBearerAuth:
    """Fail-closed Bearer token verifier backed by a SHA-256 hashed JSON file.

    Entry format::

        {"client_id": "ci", "sha256": "<hex>", "scopes": ["ro"],
         "expires_at": "2027-01-31T00:00:00Z",                                  # optional hard expiry
         "previous": [{"sha256": "<old hex>", "valid_until": "2026-12-04T00:00:00Z"}]}  # soft rotation

    A malformed ``expires_at`` / ``valid_until`` disables that entry / digest (fail-closed). A previous
    digest is never honoured past the client's ``expires_at``.
    """

    def __init__(self, tokens_path: Path | str, *, check_permissions: bool = True) -> None:
        self.tokens_path = Path(tokens_path)
        self.check_permissions = check_permissions
        self._lock = threading.Lock()
        self._stat_sig: tuple[int, int, int] | None = None
        self._clients: list[tuple[str, ClientIdentity, float | None]] = []

    def _load_unlocked(self) -> None:
        if self.tokens_path.is_symlink() or not self.tokens_path.is_file():
            self._clients = []
            self._stat_sig = None
            return
        st = self.tokens_path.stat()
        sig = (st.st_mtime_ns, st.st_ctime_ns, st.st_mode)
        if sig == self._stat_sig and self._clients:
            return
        if self.check_permissions and (stat.S_IMODE(st.st_mode) & 0o027) != 0:
            # Fail-closed: refuse token file if writable by group or accessible to others.
            self._clients = []
            self._stat_sig = None
            return
        raw = json.loads(self.tokens_path.read_text(encoding="utf-8"))
        entries = raw.get("clients") if isinstance(raw, dict) else None
        if not isinstance(entries, list):
            self._clients = []
            self._stat_sig = None
            return

        loaded: list[tuple[str, ClientIdentity, float | None]] = []
        for item in entries:
            if not isinstance(item, dict):
                continue
            cid = str(item.get("client_id") or "").strip()
            digest = str(item.get("sha256") or "").strip().lower()
            scopes_raw = item.get("scopes") or []
            mode = str(item.get("response_mode") or "dual").strip()
            try:
                rpm = int(item.get("rate_limit_rpm") or 60)
                expires_at = _parse_instant(item["expires_at"]) if item.get("expires_at") not in (None, "") else None
            except (TypeError, ValueError, OverflowError):
                continue  # fail-closed: unreadable limits or expiry disable the client
            if not cid or not _valid_digest(digest):
                continue
            if not isinstance(scopes_raw, list) or not scopes_raw:
                continue
            if mode not in VALID_RESPONSE_MODES:
                mode = "dual"
            ident = ClientIdentity(
                client_id=cid,
                scopes=frozenset(str(s) for s in scopes_raw),
                response_mode=mode,
                rate_limit_rpm=max(1, min(600, rpm)),
                expires_at=expires_at,
            )
            loaded.append((digest, ident, expires_at))
            for prev in item.get("previous") or []:
                if not isinstance(prev, dict):
                    continue
                p_digest = str(prev.get("sha256") or "").strip().lower()
                try:
                    until = _parse_instant(prev.get("valid_until"))
                except (TypeError, ValueError, OverflowError):
                    continue  # a previous digest without a valid deadline is never accepted
                if not _valid_digest(p_digest) or until is None:
                    continue
                if expires_at is not None:
                    until = min(until, expires_at)
                loaded.append((p_digest, ident, until))
        self._clients = loaded
        self._stat_sig = sig

    def authenticate_header(self, auth_header: str | None) -> ClientIdentity | None:
        if not auth_header:
            return None
        parts = auth_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        token = parts[1].strip()
        if len(token) < 16 or len(token) > 512:
            return None
        candidate = hashlib.sha256(token.encode("utf-8")).hexdigest()

        clients = self._current_clients()
        if clients is None:
            return None
        now = time.time()
        matched: ClientIdentity | None = None
        for digest, ident, not_after in clients:
            # constant-time over every entry; expiry checked after the comparison
            if hmac.compare_digest(candidate, digest) and (not_after is None or now < not_after):
                matched = ident
        return matched

    def _current_clients(self) -> list[tuple[str, ClientIdentity, float | None]] | None:
        """Clients of the token file as it is now (re-checked on every request, so a revocation applies at once).

        Fast path without the lock (one `lstat`) when the file is unchanged; any change, symlink, missing file
        or error goes through the locked reload, which keeps every fail-closed rule.
        """
        try:
            st = os.lstat(self.tokens_path)
        except OSError:
            st = None
        if st is not None and stat.S_ISREG(st.st_mode):
            clients, sig = self._clients, self._stat_sig  # read once: the reload replaces both
            if clients and sig == (st.st_mtime_ns, st.st_ctime_ns, st.st_mode):
                return clients
        with self._lock:
            try:
                self._load_unlocked()
            except Exception:  # noqa: BLE001
                self._clients = []
                return None
            return self._clients

    def expiring(self, within_s: float, *, now: float | None = None) -> list[tuple[str, float]]:
        """(client_id, deadline) of current tokens or rotation graces ending within ``within_s`` (for alerts)."""
        now = time.time() if now is None else now
        with self._lock:
            try:
                self._load_unlocked()
            except Exception:  # noqa: BLE001
                return []
            return sorted({(ident.client_id, na) for _, ident, na in self._clients
                           if na is not None and now <= na <= now + within_s}, key=lambda x: x[1])


class SlidingWindowRateLimiter:
    """Thread-safe per-client sliding 60-second request rate limiter."""

    def __init__(self, window_s: float = 60.0) -> None:
        self.window_s = window_s
        self._lock = threading.Lock()
        self._hits: dict[str, list[float]] = {}
        self._last_sweep = time.monotonic()

    def _sweep_unlocked(self, now: float, cutoff: float) -> None:
        """Evict clients whose hits all expired (bounded memory under many client ids)."""
        if now - self._last_sweep < self.window_s:
            return
        self._last_sweep = now
        for cid in [c for c, hits in self._hits.items() if not hits or hits[-1] <= cutoff]:
            del self._hits[cid]

    def allow(self, client_id: str, limit_rpm: int) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_s
        with self._lock:
            self._sweep_unlocked(now, cutoff)
            recent = [t for t in self._hits.get(client_id, []) if t > cutoff]
            if len(recent) >= limit_rpm:
                self._hits[client_id] = recent
                retry_after = max(1, int(self.window_s - (now - recent[0])) + 1)
                return False, retry_after
            recent.append(now)
            self._hits[client_id] = recent
            return True, 0
