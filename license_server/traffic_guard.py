"""Traffic limits that keep anonymous requests from waking the database.

The licensing database (Neon) bills compute while it is awake and suspends
after a few idle minutes. Any request that opens it keeps it awake, so an
anonymous client repeating junk every few minutes could burn the free monthly
allowance on its own. Three cheap guards, all in process memory (the service
runs one worker):

- ``RateLimiter``: per-client request quota. Unlike the former dict it never
  wipes every client's history when it is full: it evicts the oldest entries.
- ``DatabaseWakeBrake``: counts requests that opened the database and then
  were refused (unknown key, forged renewal). Above a threshold, further
  anonymous database work is answered "try later" without opening it. Genuine
  renewals of new clients never reach it: they are verified cryptographically
  first (see ``license_v2_routes``).
- ``plausible_activation_key``: rejects keys that cannot exist before any query.
"""
from __future__ import annotations

import os
import re
import threading
import time
from collections import OrderedDict, deque


class RateLimiter:
    """Sliding-window quota per client key, bounded in memory."""

    def __init__(self, max_keys: int = 10_000, clock=time.monotonic):
        self._max_keys = max_keys
        self._clock = clock
        self._hits: OrderedDict[str, deque] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window: float) -> bool:
        now = self._clock()
        with self._lock:
            hits = self._hits.get(key)
            if hits is None:
                while len(self._hits) >= self._max_keys:
                    self._hits.popitem(last=False)  # oldest client first
                hits = self._hits[key] = deque()
            else:
                self._hits.move_to_end(key)
            while hits and now - hits[0] >= window:
                hits.popleft()
            if len(hits) >= limit:
                return False
            hits.append(now)
            return True


def _env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        return min(high, max(low, int(os.environ.get(name, default))))
    except ValueError:
        return default


class DatabaseWakeBrake:
    """Stops anonymous database work after too many refused attempts.

    Two levels, so one abuser cannot switch it on for everyone:
    - per client (IP): a few refusals in the window stop that client only;
    - global: a much higher threshold, the last line against a distributed flood.
    """

    def __init__(self, limit: int | None = None, window: float | None = None, *,
                 per_client: int | None = None, max_clients: int = 10_000, clock=time.monotonic):
        self.limit = limit if limit is not None else _env_int("LICENSE_DB_WAKE_LIMIT", 200, 1, 100_000)
        self.per_client = per_client if per_client is not None else _env_int(
            "LICENSE_DB_WAKE_PER_CLIENT", 8, 1, 10_000
        )
        self.window = window if window is not None else _env_int(
            "LICENSE_DB_WAKE_WINDOW_SECONDS", 600, 60, 86_400
        )
        self._clock = clock
        self._refusals: deque = deque()
        self._clients: OrderedDict = OrderedDict()
        self._max_clients = max_clients
        self._lock = threading.Lock()

    def _prune(self, bucket: deque, now: float) -> None:
        while bucket and now - bucket[0] >= self.window:
            bucket.popleft()

    def engaged(self, client: str = "") -> bool:
        with self._lock:
            now = self._clock()
            self._prune(self._refusals, now)
            if len(self._refusals) >= self.limit:
                return True
            bucket = self._clients.get(client) if client else None
            if bucket is None:
                return False
            self._prune(bucket, now)
            return len(bucket) >= self.per_client

    def record_refusal(self, client: str = "") -> None:
        with self._lock:
            now = self._clock()
            self._prune(self._refusals, now)
            self._refusals.append(now)
            if not client:
                return
            bucket = self._clients.pop(client, None) or deque()
            self._prune(bucket, now)
            bucket.append(now)
            self._clients[client] = bucket
            while len(self._clients) > self._max_clients:
                self._clients.popitem(last=False)


BRAKE_MESSAGE = "Servizio licenze momentaneamente occupato: riprova tra qualche minuto."

# Keys issued so far are ``TAPE-`` followed by hex or alphanumeric groups; keys
# imported from the legacy table are stored upper-cased and trimmed. Anything
# outside this alphabet or shorter than 12 characters cannot match a stored
# hash, so it is refused without a query.
_PLAUSIBLE_KEY = re.compile(r"[A-Z0-9][A-Z0-9_-]{11,127}")


def plausible_activation_key(normalized_key: str) -> bool:
    return bool(_PLAUSIBLE_KEY.fullmatch(normalized_key or ""))
