"""Activation and renewal routes of licensing protocol v2.

Cost rule (see ``traffic_guard``): no anonymous request opens the database
without first passing a check that costs nothing.

- ``/api/v2/challenge`` never opens it: challenges are stateless MAC tokens.
- ``/api/v2/verify`` from current clients carries the device's last lease: the
  server signature on it, the device key it names and the device's signature on
  the challenge are all checked before the database is opened. Older clients
  send no lease; their requests (and every forged one) go through the database
  wake brake.
- ``/api/v2/activate`` refuses impossible keys before any query, and an
  unknown key counts against the brake.
"""
from __future__ import annotations

import hmac
import uuid
from datetime import datetime, timezone
from typing import Callable

from flask import Blueprint, jsonify, request

from license_protocol import (
    MAX_ACTIVATION_KEY_INPUT,
    LicenseProtocolError,
    decode_and_verify_lease,
    normalize_activation_key,
    public_key_from_b64,
    public_key_sha256,
    verify_challenge_signature,
)

try:
    from license_server import challenge_tokens
    from license_server.device_binding import BindingRefused, bind_device
    from license_server.license_v2 import (
        GENERIC_INVALID, _audit, _iso, _issue_lease, _key_hash, _now,
        _required_secret, _valid_license, _verification_keys,
    )
    from license_server.traffic_guard import (
        BRAKE_MESSAGE, DatabaseWakeBrake, plausible_activation_key,
    )
except ImportError:  # deployed side by side under /opt/license_server
    import challenge_tokens
    from device_binding import BindingRefused, bind_device
    from license_v2 import (
        GENERIC_INVALID, _audit, _iso, _issue_lease, _key_hash, _now,
        _required_secret, _valid_license, _verification_keys,
    )
    from traffic_guard import BRAKE_MESSAGE, DatabaseWakeBrake, plausible_activation_key

CHALLENGE_EXPIRED = "Richiesta di rinnovo scaduta: riprova."


def _refusal(status: int, message: str = GENERIC_INVALID, **extra):
    return jsonify({"ok": False, "message": message, **extra}), status


def _busy():
    # 503 with a JSON body: clients treat it as "service unavailable", never
    # as a refusal of the license.
    return jsonify({"ok": False, "message": BRAKE_MESSAGE, "code": "busy"}), 503


def _proven_by_lease(body: dict, license_id: str, device_id: str, challenge: str, signature: str) -> bool:
    """True when the request proves possession of a device the server once signed."""
    lease = body.get("lease")
    public_key = body.get("device_public_key")
    if not isinstance(lease, str) or not lease or not isinstance(public_key, str) or len(public_key) > 128:
        return False
    try:
        payload = decode_and_verify_lease(lease, _verification_keys(), require_fresh=False)
        if payload["license_id"] != license_id or payload["device_id"] != device_id:
            return False
        if not hmac.compare_digest(public_key_sha256(public_key), payload["device_public_key_sha256"]):
            return False
        verify_challenge_signature(public_key, signature, license_id, device_id, challenge)
    except (LicenseProtocolError, RuntimeError, ValueError, TypeError):
        # A lease signed by a retired key, a corrupted copy...: no shortcut,
        # the request takes the database path like an older client.
        return False
    return True


def create_blueprint(
    get_db: Callable,
    check_rate: Callable[[str, int, int], bool],
    *,
    brake: DatabaseWakeBrake | None = None,
) -> Blueprint:
    bp = Blueprint("license_v2", __name__)
    wake_brake = brake or DatabaseWakeBrake()
    bp.wake_brake = wake_brake  # exposed for tests and diagnostics

    def _client() -> str:
        return request.remote_addr or "unknown"

    def limited(limit: int = 20) -> bool:
        return check_rate(request.remote_addr or "unknown", limit, 60)

    @bp.post("/api/v2/activate")
    def activate_v2():
        if not limited(10):
            return _refusal(429, "Troppe richieste.")
        body = request.get_json(silent=True) or {}
        raw_key = str(body.get("activation_key") or "")
        # Typographic dashes and invisible spaces from mail/chat copies: the
        # same canonical form the desktop client computes (license_protocol).
        activation_key = (
            normalize_activation_key(raw_key) if len(raw_key) <= MAX_ACTIVATION_KEY_INPUT else ""
        )
        device_id = str(body.get("device_id") or "").strip()
        public_key = str(body.get("device_public_key") or "").strip()
        if (
            not activation_key
            or len(activation_key) > 128
            or not device_id.startswith("dev_")
            or len(device_id) > 80
            or len(public_key) > 128
        ):
            return _refusal(400)
        try:
            public_key_from_b64(public_key)
            fingerprint = public_key_sha256(public_key)
            pepper = _required_secret("LICENSE_KEY_PEPPER")
        except (LicenseProtocolError, RuntimeError):
            return _refusal(503, "Servizio licensing non configurato.")
        if not plausible_activation_key(activation_key):
            return _refusal(403)
        if wake_brake.engaged(_client()):
            return _busy()

        db = get_db()
        db.execute("BEGIN IMMEDIATE")
        try:
            lic = db.execute(
                "SELECT * FROM licenses_v2 WHERE key_hash=?",
                (_key_hash(activation_key, pepper),),
            ).fetchone()
            if not lic or not _valid_license(db, lic["id"]):
                db.rollback()
                wake_brake.record_refusal(_client())
                return _refusal(403)
            try:
                lease = bind_device(
                    db, lic, device_id=device_id, public_key=public_key,
                    fingerprint=fingerprint, via="key",
                )
            except BindingRefused as refused:
                db.rollback()
                return _refusal(refused.status, refused.message, code=refused.code)
            db.commit()
            return jsonify({"ok": True, "lease": lease})
        except Exception:
            db.rollback()
            raise

    @bp.post("/api/v2/challenge")
    def challenge_v2():
        if not limited(30):
            return _refusal(429, "Troppe richieste.")
        body = request.get_json(silent=True) or {}
        license_id = str(body.get("license_id") or "")
        device_id = str(body.get("device_id") or "")
        if not license_id or not device_id or len(license_id) > 80 or len(device_id) > 80:
            return _refusal(400)
        try:
            pepper = _required_secret("LICENSE_KEY_PEPPER")
        except RuntimeError:
            return _refusal(503, "Servizio licensing non configurato.")
        token, _expiry = challenge_tokens.issue(license_id, device_id, pepper=pepper)
        return jsonify({"ok": True, "challenge": token})

    @bp.post("/api/v2/verify")
    def verify_v2():
        if not limited(30):
            return _refusal(429, "Troppe richieste.")
        body = request.get_json(silent=True) or {}
        license_id = str(body.get("license_id") or "")
        device_id = str(body.get("device_id") or "")
        challenge = str(body.get("challenge") or "")
        signature = str(body.get("signature") or "")
        if any(len(value) > 256 for value in (license_id, device_id, challenge, signature)):
            return _refusal(400)
        try:
            pepper = _required_secret("LICENSE_KEY_PEPPER")
        except RuntimeError:
            return _refusal(503, "Servizio licensing non configurato.")
        expiry = challenge_tokens.check(challenge, license_id, device_id, pepper=pepper)
        if expiry is None:
            # Not a verdict on the license (422 is outside the clients'
            # refusal statuses): a slow or interrupted renewal is retried.
            return _refusal(422, CHALLENGE_EXPIRED, code="challenge_expired")
        proven = _proven_by_lease(body, license_id, device_id, challenge, signature)
        if not proven and wake_brake.engaged(_client()):
            return _busy()

        def refuse():
            db.rollback()
            if not proven:
                wake_brake.record_refusal(_client())
            return _refusal(403)

        db = get_db()
        db.execute("BEGIN IMMEDIATE")
        try:
            lic = _valid_license(db, license_id)
            device = db.execute(
                "SELECT * FROM devices_v2 WHERE id=? AND license_id=? AND revoked=0",
                (device_id, license_id),
            ).fetchone()
            if not lic or not device:
                return refuse()
            try:
                verify_challenge_signature(device["public_key"], signature, license_id, device_id, challenge)
            except LicenseProtocolError:
                return refuse()
            now = _now()
            expires_at = datetime.fromtimestamp(expiry, timezone.utc)
            consumed = db.execute(
                "INSERT INTO challenges_v2 (id,license_id,device_id,challenge,expires_at,consumed_at) "
                "VALUES(?,?,?,?,?,?) ON CONFLICT(challenge) DO NOTHING",
                (f"chl_{uuid.uuid4().hex}", license_id, device_id, challenge, _iso(expires_at), _iso(now)),
            )
            if consumed.rowcount != 1:
                return refuse()  # replay of an already used challenge
            db.execute("DELETE FROM challenges_v2 WHERE expires_at<?", (_iso(now),))
            db.execute("UPDATE devices_v2 SET last_seen=? WHERE id=?", (_iso(now), device_id))
            _audit(db, "lease_refreshed", license_id, device_id)
            lease = _issue_lease(db, lic, device)
            db.commit()
            return jsonify({"ok": True, "lease": lease})
        except Exception:
            db.rollback()
            raise

    return bp
