"""Account routes: browser sign-in hand-off, login exchange, signed account actions.

Flow (no route opens the database before a cryptographic check passes):

1. The sign-in page (tapesense.com/accedi) signs the user in with Firebase and
   posts the ID token to ``/api/v3/auth/code`` with the app's PKCE challenge and
   device id. The token is verified against Google's public certificates and a
   one-time code (10 minutes) is returned. No database.
2. The page hands the code to the app (redirect to its loopback listener, or the
   user types it). The app calls ``/api/v3/account/exchange`` with the code, its
   PKCE verifier and a signature of its device key. Only then the database is
   opened: account created or updated, summary returned with a short-lived,
   device-bound action token.
3. ``/api/v3/account/action`` runs one action (status, activate, link, release,
   logout). Each request is signed by the same device key, timestamped and
   carries a nonce that is accepted once.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
from typing import Callable

from flask import Blueprint, jsonify, request

from license_protocol import (
    LicenseProtocolError,
    decode_and_verify_lease,
    public_key_from_b64,
    public_key_sha256,
    verify_account_request,
)

try:
    from license_server import accounts_service as service
    from license_server.account_codes import ActionTokens, LoginCodes, normalize_code
    from license_server.firebase_tokens import FirebaseTokenError, FirebaseUnavailable, FirebaseVerifier
    from license_server.license_v2 import _required_secret, _verification_keys
except ImportError:  # deployed side by side under /opt/license_server
    import accounts_service as service
    from account_codes import ActionTokens, LoginCodes, normalize_code
    from firebase_tokens import FirebaseTokenError, FirebaseUnavailable, FirebaseVerifier
    from license_v2 import _required_secret, _verification_keys

_PKCE_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")
_PKCE_VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")
_DEVICE_ID = re.compile(r"dev_[0-9a-f]{32}")
_DEFAULT_WEB_ORIGINS = "https://tapesense.com,https://www.tapesense.com"
ACTIONS = frozenset({"status", "activate", "link_device", "link_key", "release", "logout"})


def _error(status: int, message: str, code: str, **extra):
    return jsonify({"ok": False, "message": message, "code": code, **extra}), status


def _web_origins() -> set[str]:
    raw = os.environ.get("ACCOUNT_WEB_ORIGINS", _DEFAULT_WEB_ORIGINS)
    return {origin.strip().rstrip("/") for origin in raw.split(",") if origin.strip()}


def _pkce_matches(verifier: str, challenge: str) -> bool:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(computed, challenge)


def _device_label(value) -> str:
    text = "".join(ch for ch in str(value or "") if ch.isprintable()).strip()
    return text[:64]


def create_account_blueprint(
    get_db: Callable,
    check_rate: Callable[[str, int, int], bool],
    *,
    verifier: FirebaseVerifier | None = None,
    codes: LoginCodes | None = None,
    actions: ActionTokens | None = None,
) -> Blueprint:
    bp = Blueprint("accounts_v3", __name__)
    firebase = verifier or FirebaseVerifier()
    login_codes = codes or LoginCodes()
    action_tokens = actions or ActionTokens()

    def limited(limit: int) -> bool:
        return check_rate(request.remote_addr or "unknown", limit, 60)

    def cors(response):
        origin = (request.headers.get("Origin") or "").rstrip("/")
        if origin and origin in _web_origins():
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type"
            response.headers["Access-Control-Max-Age"] = "600"
            response.headers["Vary"] = "Origin"
        return response

    @bp.route("/api/v3/auth/code", methods=["OPTIONS"])
    def auth_code_preflight():
        return cors(jsonify({"ok": True}))

    @bp.post("/api/v3/auth/code")
    def auth_code():
        """Sign-in page → one-time code. Never opens the database."""
        response, status = _auth_code_result()
        return cors(response), status

    def _auth_code_result():
        if not limited(20):
            return _error(429, "Troppe richieste: riprova tra un minuto.", "rate_limited")
        body = request.get_json(silent=True) or {}
        challenge = str(body.get("code_challenge") or "")
        device_id = str(body.get("device_id") or "")
        if not _PKCE_CHALLENGE.fullmatch(challenge) or not _DEVICE_ID.fullmatch(device_id):
            return _error(400, "Collegamento non valido: riapri l'accesso da TapeSense.", "bad_request")
        try:
            identity = firebase.verify(str(body.get("id_token") or ""))
        except FirebaseUnavailable as exc:
            return _error(503, str(exc), "unavailable")
        except FirebaseTokenError as exc:
            return _error(401, str(exc), "invalid_token")
        code = login_codes.issue(uid=identity.uid, email=identity.email, provider=identity.provider,
                                 code_challenge=challenge, device_id=device_id)
        return jsonify({"ok": True, "code": code}), 200

    @bp.post("/api/v3/account/exchange")
    def exchange():
        if not limited(20):
            return _error(429, "Troppe richieste: riprova tra un minuto.", "rate_limited")
        body = request.get_json(silent=True) or {}
        code = normalize_code(body.get("code"))
        verifier_text = str(body.get("code_verifier") or "")
        device_id = str(body.get("device_id") or "")
        public_key = str(body.get("device_public_key") or "")
        signature = str(body.get("signature") or "")
        if (len(code) != 8 or not _PKCE_VERIFIER.fullmatch(verifier_text)
                or not _DEVICE_ID.fullmatch(device_id) or len(public_key) > 128 or len(signature) > 128):
            return _error(400, "Richiesta di accesso non valida.", "bad_request")
        try:
            public_key_from_b64(public_key)
            verify_account_request(public_key, signature, "exchange",
                                   {"code": code, "device_id": device_id, "device_public_key": public_key})
        except LicenseProtocolError:
            return _error(401, "Richiesta di accesso non valida.", "bad_signature")
        grant = login_codes.redeem(code)
        if (grant is None or grant.device_id != device_id
                or not _pkce_matches(verifier_text, grant.code_challenge)):
            return _error(401, "Codice di accesso scaduto o non valido: accedi di nuovo.", "code_invalid")

        db = get_db()
        db.execute("BEGIN IMMEDIATE")
        try:
            account = service.upsert_account(db, uid=grant.uid, email=grant.email)
            result = service.summary(db, account["id"], device_id)
            db.commit()
        except Exception:
            db.rollback()
            login_codes.restore(code, grant)  # database asleep or failing: the code stays usable
            raise
        token, expires = action_tokens.issue(account_id=account["id"], device_id=device_id,
                                             device_public_key=public_key)
        return jsonify({"ok": True, **result, "action_token": token, "action_expires_at": int(expires)})

    @bp.post("/api/v3/account/action")
    def action():
        if not limited(30):
            return _error(429, "Troppe richieste: riprova tra un minuto.", "rate_limited")
        body = request.get_json(silent=True) or {}
        token = str(body.get("action_token") or "")
        name = str(body.get("action") or "")
        params = body.get("params") if isinstance(body.get("params"), dict) else {}
        timestamp, nonce = body.get("ts"), body.get("nonce")
        grant = action_tokens.peek(token)
        if grant is None:
            return _error(401, "Sessione scaduta: accedi di nuovo.", "session_expired")
        if name not in ACTIONS:
            return _error(400, "Azione sconosciuta.", "bad_request")
        try:
            verify_account_request(grant.device_public_key, str(body.get("signature") or ""), "action",
                                   {"action_token": token, "action": name, "params": params,
                                    "ts": timestamp, "nonce": nonce})
        except LicenseProtocolError:
            return _error(401, "Richiesta non firmata da questo computer.", "bad_signature")
        if not action_tokens.consume_nonce(token, nonce, timestamp):
            return _error(401, "Richiesta ripetuta o con l'orologio sbagliato.", "replay")
        if name == "logout":
            action_tokens.revoke(token)
            return jsonify({"ok": True})
        fingerprint = public_key_sha256(grant.device_public_key)
        proof = None
        if name == "link_device":
            # Checked before the database: a fresh lease of this very device.
            try:
                proof = decode_and_verify_lease(str(params.get("lease") or ""), _verification_keys())
            except (LicenseProtocolError, RuntimeError, ValueError):
                return _error(403, "La licenza di questo computer non è attiva.", "license_invalid")
            if proof["device_id"] != grant.device_id or proof["device_public_key_sha256"] != fingerprint:
                return _error(403, "La licenza di questo computer non è attiva.", "license_invalid")

        db = get_db()
        db.execute("BEGIN IMMEDIATE")
        try:
            extra = {}
            if name == "activate":
                extra["lease"] = service.activate(
                    db, grant.account_id, license_id=params.get("license_id") or None,
                    device_id=grant.device_id, public_key=grant.device_public_key,
                    public_key_sha256=fingerprint, label=_device_label(params.get("label")))
            elif name == "link_device":
                extra["result"] = service.link_by_device(
                    db, grant.account_id, license_id=proof["license_id"],
                    device_id=grant.device_id, public_key_sha256=fingerprint,
                    label=_device_label(params.get("label")))
            elif name == "link_key":
                extra["result"] = service.link_by_key(
                    db, grant.account_id, activation_key=str(params.get("activation_key") or ""),
                    pepper=_required_secret("LICENSE_KEY_PEPPER"))
            elif name == "release":
                service.release_device(db, grant.account_id, device_id=str(params.get("device_id") or ""))
            result = service.summary(db, grant.account_id, grant.device_id)
            db.commit()
        except service.AccountError as refused:
            db.rollback()
            return _error(refused.status, refused.message, refused.code, **refused.extra)
        except Exception:
            db.rollback()
            raise
        return jsonify({"ok": True, **result, **extra})

    return bp
