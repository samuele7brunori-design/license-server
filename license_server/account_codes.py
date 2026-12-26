"""Short-lived login codes and account action tokens, kept in process memory.

Neither needs the database: the service runs one worker, and losing them on a
restart only means signing in again. Both are useless alone: a login code also
needs the PKCE verifier and the device signature held by the app; an action
token also needs a fresh device signature on every request.
"""
from __future__ import annotations

import hmac
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field

CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L: typed by hand
CODE_LENGTH = 8
CODE_TTL_SECONDS = 10 * 60
ACTION_TTL_SECONDS = 10 * 60
CLOCK_SKEW_SECONDS = 300
_MAX_ENTRIES = 2000


def normalize_code(value: str) -> str:
    return "".join(ch for ch in str(value or "").upper() if ch in CODE_ALPHABET)


@dataclass
class LoginGrant:
    uid: str
    email: str
    provider: str
    code_challenge: str
    device_id: str
    expires: float


@dataclass
class ActionGrant:
    account_id: str
    device_id: str
    device_public_key: str
    expires: float
    nonces: set = field(default_factory=set)


class _BoundedStore:
    def __init__(self, clock):
        self._clock = clock
        self._items: OrderedDict = OrderedDict()
        self._lock = threading.Lock()

    def _prune(self, now: float) -> None:
        for key in [k for k, v in self._items.items() if v.expires <= now]:
            del self._items[key]
        while len(self._items) >= _MAX_ENTRIES:
            self._items.popitem(last=False)


class LoginCodes(_BoundedStore):
    def __init__(self, clock=time.time):
        super().__init__(clock)

    def issue(self, *, uid: str, email: str, provider: str, code_challenge: str, device_id: str) -> str:
        with self._lock:
            now = self._clock()
            self._prune(now)
            while True:
                code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))
                if code not in self._items:
                    break
            self._items[code] = LoginGrant(uid, email, provider, code_challenge, device_id,
                                           now + CODE_TTL_SECONDS)
            return code

    def redeem(self, code: str) -> LoginGrant | None:
        """Single use: the code is gone after the first attempt, right or wrong."""
        with self._lock:
            grant = self._items.pop(normalize_code(code), None)
            if grant is None or grant.expires <= self._clock():
                return None
            return grant


    def restore(self, code: str, grant: LoginGrant) -> None:
        """Give a code back after a server-side failure, so the user can retry."""
        with self._lock:
            if grant.expires > self._clock():
                self._items[normalize_code(code)] = grant


class ActionTokens(_BoundedStore):
    def __init__(self, clock=time.time):
        super().__init__(clock)

    def issue(self, *, account_id: str, device_id: str, device_public_key: str) -> tuple[str, float]:
        with self._lock:
            now = self._clock()
            self._prune(now)
            token = secrets.token_urlsafe(32)
            expires = now + ACTION_TTL_SECONDS
            self._items[token] = ActionGrant(account_id, device_id, device_public_key, expires)
            return token, expires

    def peek(self, token: str) -> ActionGrant | None:
        with self._lock:
            for known, grant in self._items.items():
                if hmac.compare_digest(known, str(token or "")) and grant.expires > self._clock():
                    return grant
            return None

    def consume_nonce(self, token: str, nonce: str, timestamp: int) -> bool:
        """Accept each (token, nonce) once, with a timestamp near the server clock."""
        if not isinstance(nonce, str) or not 16 <= len(nonce) <= 64:
            return False
        if not isinstance(timestamp, int) or abs(self._clock() - timestamp) > CLOCK_SKEW_SECONDS:
            return False
        with self._lock:
            grant = self._items.get(str(token or ""))
            if grant is None or grant.expires <= self._clock() or nonce in grant.nonces:
                return False
            grant.nonces.add(nonce)
            return True

    def revoke(self, token: str) -> None:
        with self._lock:
            self._items.pop(str(token or ""), None)
