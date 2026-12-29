"""Account operations on the licensing database: identity, ownership, devices.

Every function runs inside a transaction opened by the caller and raises
``AccountError`` for a deliberate refusal. Routes call them only after a
cryptographic check passed (login code + PKCE + device signature, or a signed
action), so these are the only account paths that wake the database.
"""
from __future__ import annotations

import os
import uuid
from datetime import timedelta

from license_protocol import MAX_ACTIVATION_KEY_INPUT, normalize_activation_key

try:
    from license_server.device_binding import BindingRefused, active_devices, bind_device, lock_license
    from license_server.license_v2 import (
        _audit, _iso, _key_hash, _now, _valid_license, row_value,
    )
    from license_server.traffic_guard import plausible_activation_key
except ImportError:  # deployed side by side under /opt/license_server
    from device_binding import BindingRefused, active_devices, bind_device, lock_license
    from license_v2 import _audit, _iso, _key_hash, _now, _valid_license, row_value
    from traffic_guard import plausible_activation_key

IDENTITY_PROVIDER = "firebase"
RELEASE_WINDOW_DAYS = 30


class AccountError(Exception):
    def __init__(self, status: int, message: str, code: str, **extra):
        super().__init__(message)
        self.status, self.message, self.code, self.extra = status, message, code, extra


def release_limit() -> int:
    try:
        return min(10, max(0, int(os.environ.get("ACCOUNT_DEVICE_RELEASES_PER_30_DAYS", "2"))))
    except ValueError:
        return 2


def mask_email(email: str) -> str:
    """m***@g***.com: enough to recognise one's own address, not to harvest it."""
    local, _, domain = (email or "").partition("@")
    name, dot, tld = domain.rpartition(".")
    if not local or not name:
        return "***"
    return f"{local[0]}***@{name[0]}***{dot}{tld}"


def upsert_account(db, *, uid: str, email: str) -> dict:
    """The account of this sign-in identity, created on first login."""
    now = _iso(_now())
    row = db.execute(
        "SELECT a.* FROM account_identities i JOIN accounts a ON a.id=i.account_id "
        "WHERE i.provider=? AND i.subject=? AND a.deleted_at IS NULL",
        (IDENTITY_PROVIDER, uid),
    ).fetchone()
    if row:
        account_id = row["id"]
        db.execute("UPDATE accounts SET email=?, email_verified=1, last_login_at=? WHERE id=?",
                   (email, now, account_id))
        db.execute("UPDATE account_identities SET email_at_link=?, last_login_at=? "
                   "WHERE provider=? AND subject=?", (email, now, IDENTITY_PROVIDER, uid))
    else:
        account_id = f"acc_{uuid.uuid4().hex}"
        db.execute("INSERT INTO accounts (id,email,email_verified,created_at,last_login_at) "
                   "VALUES(?,?,1,?,?)", (account_id, email, now, now))
        db.execute("INSERT INTO account_identities "
                   "(account_id,provider,subject,email_at_link,created_at,last_login_at) "
                   "VALUES(?,?,?,?,?,?)", (account_id, IDENTITY_PROVIDER, uid, email, now, now))
        _audit(db, "account_created", account_id=account_id)
    return {"id": account_id, "email": email}


def _account_email(db, account_id: str) -> str:
    row = db.execute("SELECT email FROM accounts WHERE id=?", (account_id,)).fetchone()
    return row["email"] if row else ""


def _account_created_at(db, account_id: str) -> str:
    row = db.execute("SELECT created_at FROM accounts WHERE id=?", (account_id,)).fetchone()
    return (row["created_at"] if row else "") or ""


def summary(db, account_id: str, current_device_id: str = "") -> dict:
    """What the app shows: the account, its licenses and their active devices."""
    licenses = []
    for lic in db.execute("SELECT * FROM licenses_v2 WHERE account_id=? ORDER BY created_at",
                          (account_id,)).fetchall():
        devices = [{
            "id": device["id"],
            "label": row_value(device, "label") or "",
            "activated_at": device["activated_at"],
            "last_seen": device["last_seen"],
            "this_device": device["id"] == current_device_id,
        } for device in active_devices(db, lic["id"])]
        licenses.append({
            "id": lic["id"], "plan": lic["plan"], "expires_at": lic["expires_at"],
            "max_devices": lic["max_devices"], "key_last4": lic["key_last4"],
            "valid": _valid_license(db, lic["id"]) is not None, "devices": devices,
            # Informative (Account page): when the license was issued and joined this account.
            "created_at": row_value(lic, "created_at") or "", "linked_at": row_value(lic, "linked_at") or "",
        })
    return {
        "account": {"id": account_id, "email": _account_email(db, account_id),
                    "created_at": _account_created_at(db, account_id)},
        "licenses": licenses,
        "releases_per_30_days": release_limit(),
    }


def _link(db, lic, account_id: str, how: str) -> str:
    owner = row_value(lic, "account_id")
    if owner == account_id:
        return "already_linked"
    if owner:
        raise AccountError(409, "Questa licenza è già collegata a un altro account "
                                f"({mask_email(_account_email(db, owner))}).", "license_owned")
    updated = db.execute(
        "UPDATE licenses_v2 SET account_id=?, linked_at=? WHERE id=? AND account_id IS NULL",
        (account_id, _iso(_now()), lic["id"]),
    )
    if updated.rowcount != 1:  # linked by someone else in the meantime
        raise AccountError(409, "Questa licenza è già collegata a un altro account.", "license_owned")
    _audit(db, "license_linked", lic["id"], account_id=account_id, how=how)
    return "linked"


def link_by_device(db, account_id: str, *, license_id: str, device_id: str, public_key_sha256: str,
                   label: str = "") -> str:
    """Link the license of a device that proved it is active (fresh lease + signature).

    A computer activated with the bare key has no name yet: it takes ``label``.
    """
    lic = _valid_license(db, license_id)
    device = db.execute(
        "SELECT * FROM devices_v2 WHERE id=? AND license_id=? AND revoked=0", (device_id, license_id)
    ).fetchone()
    if not lic or not device or device["public_key_sha256"] != public_key_sha256:
        raise AccountError(403, "La licenza di questo computer non è più valida.", "license_invalid")
    if not row_value(lic, "account_id"):
        # Only the computer that activated the license first may claim it: a
        # leaked key lets a stranger take a free slot, but he always comes
        # after the owner, so his device can never move the license to his
        # account (and then release the owner's computer).
        first = db.execute(
            "SELECT id FROM devices_v2 WHERE license_id=? AND revoked=0 "
            "ORDER BY activated_at, id LIMIT 1", (license_id,),
        ).fetchone()
        if first and first["id"] != device_id:
            raise AccountError(409, "Questa licenza è attiva anche su un altro computer: collegala "
                                    "all'account dal primo computer su cui l'hai attivata. Se non lo "
                                    "hai più, scrivi all'assistenza.", "license_in_use")
    outcome = _link(db, lic, account_id, "device")
    if label and not (row_value(device, "label") or ""):
        db.execute("UPDATE devices_v2 SET label=? WHERE id=?", (label, device_id))
    return outcome


def link_by_key(db, account_id: str, *, activation_key: str, pepper: str) -> str:
    raw_key = str(activation_key or "")
    key = normalize_activation_key(raw_key) if len(raw_key) <= MAX_ACTIVATION_KEY_INPUT else ""
    if not plausible_activation_key(key):
        raise AccountError(400, "Chiave di licenza non valida.", "key_invalid")
    lic = db.execute("SELECT * FROM licenses_v2 WHERE key_hash=?", (_key_hash(key, pepper),)).fetchone()
    if not lic or not _valid_license(db, lic["id"]):
        raise AccountError(403, "Chiave di licenza non valida o non più attiva.", "key_invalid")
    if not row_value(lic, "account_id") and active_devices(db, lic["id"]):
        # The key alone is not enough while the license runs on some computer:
        # a leaked key must not let a stranger take the license from its owner.
        raise AccountError(409, "Questa licenza è già attiva su un computer: accedi all'account da quel "
                                "computer per collegarla. Se non lo hai più, scrivi all'assistenza.",
                           "license_in_use")
    return _link(db, lic, account_id, "key")


def activate(db, account_id: str, *, license_id: str | None, device_id: str,
             public_key: str, public_key_sha256: str, label: str) -> str:
    """Bind this computer to one of the account's licenses and return its lease."""
    owned = [lic for lic in db.execute("SELECT * FROM licenses_v2 WHERE account_id=?",
                                       (account_id,)).fetchall()
             if _valid_license(db, lic["id"])]
    if license_id:
        owned = [lic for lic in owned if lic["id"] == license_id]
    if not owned:
        raise AccountError(404, "Nessuna licenza attiva collegata a questo account.", "no_license")
    if len(owned) > 1:
        raise AccountError(409, "Scegli quale licenza usare su questo computer.", "choose_license",
                           licenses=[lic["id"] for lic in owned])
    try:
        return bind_device(db, owned[0], device_id=device_id, public_key=public_key,
                           fingerprint=public_key_sha256, via="account", label=label)
    except BindingRefused as refused:
        raise AccountError(refused.status, refused.message, refused.code) from refused


def release_device(db, account_id: str, *, device_id: str) -> None:
    """Free a device slot of an owned license, a limited number of times per month."""
    row = db.execute(
        "SELECT d.id, d.license_id FROM devices_v2 d JOIN licenses_v2 l ON l.id=d.license_id "
        "WHERE d.id=? AND d.revoked=0 AND l.account_id=?", (device_id, account_id),
    ).fetchone()
    if not row:
        raise AccountError(404, "Dispositivo non trovato tra quelli del tuo account.", "device_unknown")
    lock_license(db, row["license_id"])  # PostgreSQL: concurrent releases count one at a time
    since = _iso(_now() - timedelta(days=RELEASE_WINDOW_DAYS))
    used = db.execute(
        "SELECT COUNT(*) FROM license_audit_v2 WHERE license_id=? AND event_type='device_released' "
        "AND occurred_at>=?", (row["license_id"], since),
    ).fetchone()[0]
    limit = release_limit()
    if used >= limit:
        raise AccountError(429, f"Puoi liberare al massimo {limit} computer ogni {RELEASE_WINDOW_DAYS} "
                                "giorni. Per un'eccezione scrivi all'assistenza.", "release_limit")
    now = _iso(_now())
    db.execute("UPDATE devices_v2 SET revoked=1, released_at=? WHERE id=?", (now, device_id))
    _audit(db, "device_released", row["license_id"], device_id, account_id=account_id)
