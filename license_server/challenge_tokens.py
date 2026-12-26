"""Renewal challenges issued and checked without opening the database.

A challenge is ``c3.<expiry>.<nonce>.<mac>``: the MAC (keyed from the license
pepper) binds it to one license and one device for five minutes. Issuing one is
pure computation, so ``/api/v2/challenge`` can never wake the database. The
one-time use is enforced at verification, inside the transaction that already
opened the database, with an atomic insert on the unique challenge column.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time

PREFIX = "c3"
TTL_SECONDS = 300
_TOKEN = re.compile(r"c3\.(\d{10})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})")
_KEY_CONTEXT = b"TapeSense licensing v3 renewal challenge key"


def _mac_key(pepper: str) -> bytes:
    if len(pepper) < 32:
        raise RuntimeError("LICENSE_KEY_PEPPER troppo corta")
    return hmac.new(pepper.encode("utf-8"), _KEY_CONTEXT, hashlib.sha256).digest()


def _mac(pepper: str, license_id: str, device_id: str, expiry: str, nonce: str) -> str:
    message = "|".join((PREFIX, license_id, device_id, expiry, nonce)).encode("utf-8")
    digest = hmac.new(_mac_key(pepper), message, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def issue(license_id: str, device_id: str, *, pepper: str, now: float | None = None) -> tuple[str, int]:
    """Return ``(token, expiry_epoch)`` for this license and device."""
    expiry = int(now if now is not None else time.time()) + TTL_SECONDS
    nonce = secrets.token_urlsafe(16)
    expiry_text = f"{expiry:010d}"
    token = f"{PREFIX}.{expiry_text}.{nonce}.{_mac(pepper, license_id, device_id, expiry_text, nonce)}"
    return token, expiry


def check(token: str, license_id: str, device_id: str, *, pepper: str, now: float | None = None) -> int | None:
    """Return the expiry when ``token`` is authentic, unexpired and bound to them."""
    match = _TOKEN.fullmatch(token or "")
    if not match or not license_id or not device_id:
        return None
    expiry_text, nonce, mac = match.groups()
    expected = _mac(pepper, license_id, device_id, expiry_text, nonce)
    if not hmac.compare_digest(mac, expected):
        return None
    expiry = int(expiry_text)
    reference = now if now is not None else time.time()
    if expiry <= reference or expiry - reference > TTL_SECONDS + 5:
        return None
    return expiry
