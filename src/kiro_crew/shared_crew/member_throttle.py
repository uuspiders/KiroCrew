"""Back-off for wrong passwords and wrong join links on the member listener.

Failures are counted twice, per username and per client address, and either count
past :data:`FREE_FAILURES` locks that key for a doubling wait capped at
:data:`MAX_LOCK_SECS`. A success clears the username's count. In memory only: a
restart forgets the counts, which only an owner on the machine can cause.

The address is the one the reverse proxy in front of the member port reports
(:func:`client_address`); the member port binds loopback only, so whatever
connects to it is the proxy the owner runs, and that proxy must append the
client to ``X-Forwarded-For`` (Caddy and nginx's ``$proxy_add_x_forwarded_for`` do).

Anyone can lock a member's sign-in for up to :data:`MAX_LOCK_SECS` by failing
on purpose. That is the price of the per-username count; the address count
alone would let a caller with many addresses guess without limit.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

FREE_FAILURES = 5
BASE_LOCK_SECS = 30.0
MAX_LOCK_SECS = 15 * 60.0
#: Keys tracked at once; the least recently failed is dropped past it.
MAX_KEYS = 4096
#: A count with no new failure for this long starts again from zero.
FORGET_SECS = 3600.0


@dataclass
class _Count:
    failures: int
    last_at: float
    locked_until: float


class Throttle:
    """Failure counts keyed by text, with doubling lock-outs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts: OrderedDict[str, _Count] = OrderedDict()

    def retry_after(self, *keys: str, now: float | None = None) -> float:
        """Seconds until every one of *keys* may try again; 0 when none is locked."""
        at = time.monotonic() if now is None else now
        with self._lock:
            waits = [c.locked_until - at for k in keys if (c := self._counts.get(k)) is not None]
        return max([0.0, *waits])

    def fail(self, *keys: str, now: float | None = None) -> None:
        at = time.monotonic() if now is None else now
        with self._lock:
            for key in keys:
                count = self._counts.pop(key, None)
                if count is None or at - count.last_at > FORGET_SECS:
                    count = _Count(0, at, 0.0)
                count.failures += 1
                count.last_at = at
                over = count.failures - FREE_FAILURES
                if over >= 0:
                    count.locked_until = at + min(MAX_LOCK_SECS, BASE_LOCK_SECS * (2**over))
                self._counts[key] = count
            while len(self._counts) > MAX_KEYS:
                self._counts.popitem(last=False)

    def clear(self, *keys: str) -> None:
        with self._lock:
            for key in keys:
                self._counts.pop(key, None)


def client_address(request: Any) -> str:
    """The caller's address as the reverse proxy reports it, else the socket peer.

    The rightmost ``X-Forwarded-For`` entry is the one the nearest proxy added; any
    entry left of it is what the client claimed, and is never read.
    """
    headers = getattr(request, "headers", {}) or {}
    forwarded = str(headers.get("X-Forwarded-For", "") or "")
    if forwarded:
        last = forwarded.split(",")[-1].strip()
        if last:
            return last[:64]
    # ``X-Real-IP`` is never read: a proxy that does not set it passes the client's own.
    return str(getattr(request, "remote", "") or "")[:64]


#: Failures per username and per client address. Two tables, so a caller who
#: rotates claimed addresses cannot push a username's count out of its table.
USERS = Throttle()
ADDRESSES = Throttle()


def _reset_for_tests() -> None:
    global USERS, ADDRESSES
    USERS, ADDRESSES = Throttle(), Throttle()


__all__ = ["ADDRESSES", "USERS", "Throttle", "client_address"]
