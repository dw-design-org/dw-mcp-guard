"""CaMeL-lite: deterministic provenance tracking between untrusted reads and mutations.

The server is stateless at the protocol level (MCP 2026-07-28) and agents send no turn id, so the
"chain" an agent follows is approximated per authenticated client over a sliding time window:

- a call to a raw verb (untrusted third-party text: logs, WAF hits, alerts…) taints the client
  ``untrusted`` for ``window_s`` seconds;
- if that output contained a masked injection line, or an optional classifier scored it as
  suspicious, the client is tainted ``suspicious``;
- a tool call flagged as a *taint sink* (a mutation request, even one that still goes through
  out-of-band human approval) is **refused** while the client is ``suspicious`` and — in the default
  ``targeted`` mode — its action or target appears among the values of the suspicious text (CaMeL:
  follow the data, not just the time). Otherwise it goes through with the provenance (level +
  sources) so the approval request can tell the human where the agent's idea came from.
  Mode ``any`` refuses every sink while the client is ``suspicious``.

Nothing here grants anything: it only removes or annotates. State lives in memory (bounded), is
lost on restart (fail-open on restart is acceptable: injected text must be read again after it).
"""

from __future__ import annotations

import re
import threading
import time
import unicodedata
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Callable

CLEAN = "clean"
UNTRUSTED = "untrusted"
SUSPICIOUS = "suspicious"
_RANK = {CLEAN: 0, UNTRUSTED: 1, SUSPICIOUS: 2}

DEFAULT_WINDOW_S = 900.0
MAX_CLIENTS = 1024
MAX_SOURCES = 8
MAX_VALUES = 256
BLOCK_MODES = ("targeted", "any")
_TOKEN_RE = re.compile(r"[a-z0-9](?:[a-z0-9_.:/-]*[a-z0-9])?")


_TARGET_STRIP_RE = re.compile(r"[^a-z0-9_.:/ -]")


def safe_target(text: str) -> str:
    """A read target reduced to a short, inert label (names, IPs, MACs): never free text."""
    norm = unicodedata.normalize("NFKC", str(text or "")).casefold()
    return " ".join(_TARGET_STRIP_RE.sub(" ", norm).split())[:48]


def tokens(text: str) -> frozenset[str]:
    """Normalized value tokens (names, IPs, MACs, hyphenated verbs) of a text, bounded."""
    norm = unicodedata.normalize("NFKC", str(text)).casefold()
    out: list[str] = []
    for t in _TOKEN_RE.findall(norm):
        if len(t) >= 2 and t not in out:
            out.append(t)
            if len(out) >= MAX_VALUES:
                break
    return frozenset(out)


@dataclass(frozen=True)
class TaintSource:
    verb: str
    level: str
    reason: str
    at: float
    # Values found in the suspicious text (None = unknown: matches any sink in targeted mode).
    values: frozenset[str] | None = frozenset()
    # What was read (sanitized target, e.g. a container) and when (epoch seconds): the agent must be able
    # to name the real source of a block — "diagnostic" alone was read as the wrong container.
    target: str = ""
    wall: float = 0.0

    def label(self, locale: str = "fr") -> str:
        """Deterministic, injection-free description: ``verb target, lu à HH:MM`` or ``read at HH:MM``."""
        out = f"{self.verb} {self.target}".strip()
        if self.wall:
            fmt = ", read at %H:%M" if locale == "en" else ", lu à %H:%M"
            out += time.strftime(fmt, time.localtime(self.wall))
        return out

    def matches(self, wanted: frozenset[str]) -> bool:
        if self.level != SUSPICIOUS:
            return False
        return self.values is None or bool(self.values & wanted)


@dataclass(frozen=True)
class TaintState:
    """Snapshot of a client's taint: highest live level, and the live sources (most recent first)."""

    level: str = CLEAN
    sources: tuple[TaintSource, ...] = field(default_factory=tuple)

    @property
    def is_clean(self) -> bool:
        return self.level == CLEAN

    def verbs(self, level: str | None = None) -> tuple[str, ...]:
        seen: list[str] = []
        for s in self.sources:
            if (level is None or s.level == level) and s.verb not in seen:
                seen.append(s.verb)
        return tuple(seen)

    def blocking(self, wanted: frozenset[str], mode: str = "targeted") -> tuple[TaintSource, ...]:
        """Suspicious sources that refuse a sink whose action/target tokens are ``wanted``."""
        if mode == "any":
            return tuple(s for s in self.sources if s.level == SUSPICIOUS)
        return tuple(s for s in self.sources if s.matches(wanted))

    def summary(self) -> str:
        """Short, deterministic, injection-free label (verb names and fixed reasons only)."""
        if self.is_clean:
            return ""
        return ",".join(f"{s.verb}:{s.reason}" + (f"@{s.target}" if s.target else "") for s in self.sources)[:200]


class TaintTracker:
    """Per-client sliding-window taint, thread-safe and bounded (LRU on clients, cap on sources)."""

    def __init__(self, window_s: float = DEFAULT_WINDOW_S, *, clock: Callable[[], float] = time.monotonic,
                 max_clients: int = MAX_CLIENTS, suspicious_window_s: float | None = None) -> None:
        """``window_s``: lifetime of ``untrusted`` sources (provenance). ``suspicious_window_s`` (default: same):
        lifetime of ``suspicious`` sources — in targeted mode they only refuse requests that reuse the injected
        values, so they can safely outlive the provenance window (an injected request retried later stays out)."""
        if window_s <= 0:
            raise ValueError("TaintTracker.window_s must be > 0")
        sus = float(window_s) if suspicious_window_s is None else float(suspicious_window_s)
        if sus < window_s:
            raise ValueError("TaintTracker.suspicious_window_s must be >= window_s")
        self.window_s = float(window_s)
        self.suspicious_window_s = sus
        self._clock = clock
        self._max_clients = int(max_clients)
        self._lock = threading.Lock()
        self._by_client: OrderedDict[str, list[TaintSource]] = OrderedDict()

    def _live(self, client_id: str, now: float) -> list[TaintSource]:
        items = [s for s in self._by_client.get(client_id, [])
                 if now - s.at < (self.suspicious_window_s if s.level == SUSPICIOUS else self.window_s)]
        if items:
            self._by_client[client_id] = items
        else:
            self._by_client.pop(client_id, None)
        return items

    def record(self, client_id: str, verb: str, level: str, reason: str,
               values: frozenset[str] | None = frozenset(), target: str = "") -> None:
        if level not in (UNTRUSTED, SUSPICIOUS):
            raise ValueError(f"taint level must be untrusted or suspicious, not {level!r}")
        now = self._clock()
        target = safe_target(target)
        key = (str(verb)[:48], level, str(reason)[:32], target)
        with self._lock:
            live = self._live(client_id, now)
            # Same (verb, level, reason) again: refresh it and merge its values (None absorbs everything).
            for old in live:
                if (old.verb, old.level, old.reason, old.target) == key:
                    if values is None or old.values is None:
                        values = None
                    else:
                        values = frozenset(sorted(old.values | values)[:MAX_VALUES])
            src = TaintSource(verb=key[0], level=level, reason=key[2], at=now, values=values,
                              target=target, wall=time.time())
            items = [s for s in live if (s.verb, s.level, s.reason, s.target) != key]
            items.insert(0, src)
            # Keep every suspicious source before untrusted ones when trimming: they carry the block.
            items.sort(key=lambda s: (-_RANK[s.level], -s.at))
            self._by_client[client_id] = items[:MAX_SOURCES]
            self._by_client.move_to_end(client_id)
            while len(self._by_client) > self._max_clients:
                self._by_client.popitem(last=False)

    def state(self, client_id: str) -> TaintState:
        now = self._clock()
        with self._lock:
            items = sorted(self._live(client_id, now), key=lambda s: -s.at)
        if not items:
            return TaintState()
        level = max((s.level for s in items), key=_RANK.__getitem__)
        return TaintState(level=level, sources=tuple(items))

    def clear(self, client_id: str) -> None:
        with self._lock:
            self._by_client.pop(client_id, None)
