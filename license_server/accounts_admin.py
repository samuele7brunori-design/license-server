"""Manual account operations for the administrator (``manage_v2``).

Used when a customer lost the key: the administrator, after checking the
purchase, links the license to the account the customer signed in with. There
is no automatic matching by email: the purchase email is not verified.
"""
from __future__ import annotations

try:
    from license_server.license_v2 import _audit, _iso, _now, row_value
except ImportError:  # deployed side by side under /opt/license_server
    from license_v2 import _audit, _iso, _now, row_value


class AdminError(ValueError):
    pass


def find_account(db, email: str) -> dict:
    rows = db.execute("SELECT id, email FROM accounts WHERE email=? AND deleted_at IS NULL",
                      ((email or "").strip().lower(),)).fetchall()
    if not rows:
        raise AdminError("Nessun account con questa email: il cliente deve prima accedere dall'app.")
    if len(rows) > 1:
        raise AdminError("Più account con questa email: collegare per ID account.")
    return {"id": rows[0]["id"], "email": rows[0]["email"]}


def link_license(db, license_id: str, account_id: str, *, force: bool = False) -> str:
    lic = db.execute("SELECT * FROM licenses_v2 WHERE id=?", (license_id,)).fetchone()
    if not lic:
        raise AdminError("Licenza inesistente.")
    if not db.execute("SELECT 1 FROM accounts WHERE id=? AND deleted_at IS NULL", (account_id,)).fetchone():
        raise AdminError("Account inesistente.")
    owner = row_value(lic, "account_id")
    if owner == account_id:
        return "already_linked"
    if owner and not force:
        raise AdminError(f"Licenza già collegata all'account {owner}: usare --force per spostarla.")
    db.execute("UPDATE licenses_v2 SET account_id=?, linked_at=? WHERE id=?",
               (account_id, _iso(_now()), license_id))
    _audit(db, "license_linked", license_id, account_id=account_id, how="admin", previous=owner or "")
    return "moved" if owner else "linked"


def unlink_license(db, license_id: str) -> None:
    lic = db.execute("SELECT * FROM licenses_v2 WHERE id=?", (license_id,)).fetchone()
    if not lic:
        raise AdminError("Licenza inesistente.")
    owner = row_value(lic, "account_id")
    db.execute("UPDATE licenses_v2 SET account_id=NULL, linked_at=NULL WHERE id=?", (license_id,))
    _audit(db, "license_unlinked", license_id, account_id=owner or "", how="admin")
