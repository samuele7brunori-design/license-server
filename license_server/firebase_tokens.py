"""Verify Firebase Authentication ID tokens without the Firebase SDK.

An ID token is a JWT signed (RS256) by Google. Verification needs only Google's
public certificates, fetched over HTTPS and cached as their ``Cache-Control``
allows: it never opens the licensing database. The rules are the ones Firebase
documents for third-party verification: algorithm RS256, a known ``kid``,
issuer ``https://securetoken.google.com/<project>``, audience ``<project>``,
non-empty ``sub``, unexpired, not issued in the future. TapeSense also requires
a verified email and a sign-in that happened in the last few minutes, so a
token left in a browser cannot be replayed later.
"""
from __future__ import annotations

import base64
import json
import os
import re
import threading
import time
import urllib.request
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

GOOGLE_CERTS_URL = (
    "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"
)
CLOCK_SKEW_SECONDS = 300
MAX_SIGN_IN_AGE_SECONDS = 15 * 60
MAX_TOKEN_CHARS = 8192
ALLOWED_PROVIDERS = frozenset({"google.com", "password"})


class FirebaseTokenError(ValueError):
    """The token is not a valid, fresh TapeSense sign-in."""


class FirebaseUnavailable(RuntimeError):
    """Google's certificates could not be fetched: retry later."""


@dataclass(frozen=True)
class FirebaseIdentity:
    uid: str
    email: str
    provider: str


def _b64url_json(segment: str) -> dict:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise FirebaseTokenError("Token non decodificabile") from exc
    if not isinstance(value, dict):
        raise FirebaseTokenError("Token non valido")
    return value


def _b64url_bytes(segment: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except ValueError as exc:
        raise FirebaseTokenError("Firma non decodificabile") from exc


def _max_age(cache_control: str | None, default: int = 3600) -> int:
    match = re.search(r"max-age=(\d+)", cache_control or "")
    return min(int(match.group(1)), 86_400) if match else default


class CertificateCache:
    """Google's signing certificates, refreshed when stale or on an unknown kid."""

    def __init__(self, url: str | None = None, fetch=None, clock=time.time):
        self.url = url or os.environ.get("FIREBASE_CERTS_URL", "").strip() or GOOGLE_CERTS_URL
        self._fetch = fetch or self._http_fetch
        self._clock = clock
        self._keys: dict[str, rsa.RSAPublicKey] = {}
        self._expires = 0.0
        self._last_forced = 0.0
        self._lock = threading.Lock()

    def _http_fetch(self) -> tuple[dict, str | None]:
        request = urllib.request.Request(self.url, headers={"User-Agent": "TapeSense-license-server"})
        try:
            with urllib.request.urlopen(request, timeout=8) as response:
                return json.loads(response.read().decode("utf-8")), response.headers.get("Cache-Control")
        except (OSError, ValueError) as exc:
            raise FirebaseUnavailable("Certificati Google non raggiungibili") from exc

    def _load(self) -> None:
        payload, cache_control = self._fetch()
        keys = {}
        for kid, pem in (payload or {}).items():
            try:
                key = x509.load_pem_x509_certificate(pem.encode("ascii")).public_key()
            except (ValueError, AttributeError):
                continue
            if isinstance(key, rsa.RSAPublicKey):
                keys[str(kid)] = key
        if not keys:
            raise FirebaseUnavailable("Nessun certificato Google valido")
        self._keys = keys
        self._expires = self._clock() + _max_age(cache_control)

    def key_for(self, kid: str) -> rsa.RSAPublicKey | None:
        with self._lock:
            now = self._clock()
            if now >= self._expires:
                self._load()
            elif kid not in self._keys and now - self._last_forced > 60:
                # Google rotated its keys: refresh once, at most every minute.
                self._last_forced = now
                self._load()
            return self._keys.get(kid)


class FirebaseVerifier:
    def __init__(self, project_id: str | None = None, certificates: CertificateCache | None = None, clock=time.time):
        self.project_id = (project_id or os.environ.get("FIREBASE_PROJECT_ID", "")).strip()
        self.certificates = certificates or CertificateCache()
        self._clock = clock

    @property
    def configured(self) -> bool:
        return bool(self.project_id)

    def verify(self, token: str) -> FirebaseIdentity:
        if not self.configured:
            raise FirebaseUnavailable("Accesso con account non configurato sul server")
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS:
            raise FirebaseTokenError("Token mancante")
        parts = token.split(".")
        if len(parts) != 3:
            raise FirebaseTokenError("Token non valido")
        header, claims = _b64url_json(parts[0]), _b64url_json(parts[1])
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise FirebaseTokenError("Algoritmo del token non ammesso")
        key = self.certificates.key_for(header["kid"])
        if key is None:
            raise FirebaseTokenError("Chiave del token sconosciuta")
        try:
            key.verify(_b64url_bytes(parts[2]), f"{parts[0]}.{parts[1]}".encode("ascii"),
                       padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature as exc:
            raise FirebaseTokenError("Firma del token non valida") from exc
        return self._identity(claims)

    def _identity(self, claims: dict) -> FirebaseIdentity:
        now = self._clock()

        def number(name: str) -> float:
            value = claims.get(name)
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise FirebaseTokenError(f"Claim mancante: {name}")
            return float(value)

        if claims.get("aud") != self.project_id:
            raise FirebaseTokenError("Token destinato a un altro progetto")
        if claims.get("iss") != f"https://securetoken.google.com/{self.project_id}":
            raise FirebaseTokenError("Emittente del token non valido")
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject or len(subject) > 128:
            raise FirebaseTokenError("Utente del token non valido")
        if number("exp") <= now:
            raise FirebaseTokenError("Token scaduto")
        if number("iat") > now + CLOCK_SKEW_SECONDS:
            raise FirebaseTokenError("Token emesso nel futuro")
        auth_time = number("auth_time")
        if auth_time > now + CLOCK_SKEW_SECONDS or now - auth_time > MAX_SIGN_IN_AGE_SECONDS:
            raise FirebaseTokenError("Accesso non recente: accedi di nuovo")
        email = claims.get("email")
        if not isinstance(email, str) or "@" not in email or len(email) > 254:
            raise FirebaseTokenError("L'account non ha un'email")
        if claims.get("email_verified") is not True:
            raise FirebaseTokenError("Conferma prima la tua email")
        firebase = claims.get("firebase") if isinstance(claims.get("firebase"), dict) else {}
        provider = firebase.get("sign_in_provider")
        if provider not in ALLOWED_PROVIDERS:
            raise FirebaseTokenError("Metodo di accesso non ammesso")
        return FirebaseIdentity(uid=subject, email=email.strip().lower(), provider=provider)
