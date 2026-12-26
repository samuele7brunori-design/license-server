"""Bind a device to a license and issue its lease: shared by key and account activation.

The caller has opened a transaction. The license row is locked first (PostgreSQL
``FOR UPDATE``; SQLite already serializes writers with ``BEGIN IMMEDIATE``), so
two simultaneous activations cannot both pass the device-limit count.
"""
from __future__ import annotations

import hmac

try:
    from license_server.license_v2 import (
        GENERIC_INVALID, _audit, _iso, _issue_lease, _now, row_value,
    )
except ImportError:  # deployed side by side under /opt/license_server
    from license_v2 import GENERIC_INVALID, _audit, _iso, _issue_lease, _now, row_value


class BindingRefused(Exception):
    """A deliberate refusal: ``status`` and ``code`` go to the JSON verdict."""

    def __init__(self, status: int, message: str, code: str = "refused", **extra):
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code
        self.extra = extra


def lock_license(db, license_id: str) -> None:
    if getattr(db, "is_postgres", False):
        db.execute("SELECT id FROM licenses_v2 WHERE id=? FOR UPDATE", (license_id,))


def active_devices(db, license_id: str) -> list:
    return db.execute(
        "SELECT * FROM devices_v2 WHERE license_id=? AND revoked=0 ORDER BY last_seen DESC",
        (license_id,),
    ).fetchall()


def bind_device(db, lic, *, device_id: str, public_key: str, fingerprint: str,
                via: str, label: str = "") -> str:
    """Return a signed lease for ``device_id`` on ``lic`` or raise BindingRefused.

    ``via`` is "key" or "account". A license owned by an account accepts new
    devices only through that account: once linked, the bare key (which may
    have been shared) re-activates known devices but cannot add new ones.
    """
    lock_license(db, lic["id"])
    device = db.execute("SELECT * FROM devices_v2 WHERE id=?", (device_id,)).fetchone()
    now = _iso(_now())
    if device:
        if (device["license_id"] != lic["id"]
                or not hmac.compare_digest(device["public_key_sha256"], fingerprint)):
            raise BindingRefused(403, GENERIC_INVALID)
        if device["revoked"]:
            # A computer whose slot was freed comes back only through the
            # signed-in owner, and only if a slot is free again.
            if via != "account":
                raise BindingRefused(403, GENERIC_INVALID)
            if len(active_devices(db, lic["id"])) >= lic["max_devices"]:
                raise BindingRefused(409, "Limite dispositivi raggiunto.", code="device_limit")
            db.execute("UPDATE devices_v2 SET revoked=0, released_at=NULL, activated_at=?, last_seen=? "
                       "WHERE id=?", (now, now, device_id))
            _audit(db, "device_reactivated", lic["id"], device_id, via=via)
        else:
            db.execute("UPDATE devices_v2 SET last_seen=? WHERE id=?", (now, device_id))
    else:
        if via == "key" and row_value(lic, "account_id"):
            raise BindingRefused(
                403,
                "Questa licenza è collegata a un account: accedi con il tuo account per "
                "attivarla su un nuovo computer.",
                code="account_required",
            )
        count = len(active_devices(db, lic["id"]))
        if count >= lic["max_devices"]:
            raise BindingRefused(409, "Limite dispositivi raggiunto.", code="device_limit")
        db.execute(
            "INSERT INTO devices_v2 "
            "(id,license_id,public_key,public_key_sha256,activated_at,last_seen,revoked) "
            "VALUES(?,?,?,?,?,?,0)",
            (device_id, lic["id"], public_key, fingerprint, now, now),
        )
        if label:
            # Only the account path names devices, and it requires the account
            # schema (``init_schema``); the key path never touches the column.
            db.execute("UPDATE devices_v2 SET label=? WHERE id=?", (label[:64], device_id))
        _audit(db, "device_activated", lic["id"], device_id, via=via)
    device = db.execute("SELECT * FROM devices_v2 WHERE id=?", (device_id,)).fetchone()
    return _issue_lease(db, lic, device)
