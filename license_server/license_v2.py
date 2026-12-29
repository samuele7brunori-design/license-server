"""Signed, device-bound licensing API for TapeSense protocol v2."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable
from urllib.parse import unquote, urlsplit

from flask import Blueprint

try:
    from license_server.accounts_schema import init_account_schema
except ImportError:  # deployed side by side under /opt/license_server
    from accounts_schema import init_account_schema
from license_protocol import (
    LicenseProtocolError,
    decode_and_verify_lease,
    public_key_from_private_b64,
    sign_lease,
)


GENERIC_INVALID = "Licenza o dispositivo non validi."
PEPPER_FINGERPRINT_CONTEXT = b"TapeSense licensing v2 pepper fingerprint"
DATABASE_FINGERPRINT_CONTEXT = b"TapeSense licensing v2 database identity\x00"
SUPPORTED_PLANS = {"lifetime", "yearly", "monthly", "custom"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _required_secret(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Configurazione licensing v2 mancante: {name}")
    return value


def _key_hash(activation_key: str, pepper: str) -> str:
    if len(pepper) < 32:
        raise RuntimeError("LICENSE_KEY_PEPPER troppo corta")
    normalized = activation_key.strip().upper().encode("utf-8")
    return hmac.new(pepper.encode("utf-8"), normalized, hashlib.sha256).hexdigest()


def pepper_fingerprint(pepper: str) -> str:
    """Return a non-secret identifier used to detect admin/server mismatch."""
    if len(pepper) < 32:
        raise RuntimeError("LICENSE_KEY_PEPPER troppo corta")
    return hmac.new(
        pepper.encode("utf-8"), PEPPER_FINGERPRINT_CONTEXT, hashlib.sha256
    ).hexdigest()


def database_identity(database_url: str) -> str:
    """Which PostgreSQL database a connection string opens: host and name.

    User, password and parameters are left out, so two strings with different
    credentials for the same Neon database agree. Neon's "-pooler" host is the
    same endpoint as the direct one.
    """
    parsed = urlsplit((database_url or "").strip())
    try:
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        host = ""
    if parsed.scheme not in ("postgres", "postgresql") or not host:
        raise ValueError("stringa di connessione PostgreSQL non valida")
    labels = host.split(".")
    if labels[0].endswith("-pooler"):
        labels[0] = labels[0][: -len("-pooler")]
    database = unquote(parsed.path.lstrip("/")) or unquote(parsed.username or "")
    return ".".join(labels) + "/" + database


def database_fingerprint(database_url: str, pepper: str) -> str:
    """Non-secret identifier used to detect an admin console on another database.

    Computed from the connection string only: /health must never open Neon.
    """
    if len(pepper) < 32:
        raise RuntimeError("LICENSE_KEY_PEPPER troppo corta")
    return hmac.new(
        pepper.encode("utf-8"),
        DATABASE_FINGERPRINT_CONTEXT + database_identity(database_url).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def init_schema(connection: sqlite3.Connection) -> None:
    if getattr(connection, "is_postgres", False):
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS licenses_v2 (
                id             TEXT PRIMARY KEY,
                key_hash       TEXT NOT NULL UNIQUE,
                key_last4      TEXT NOT NULL,
                plan           TEXT NOT NULL,
                features_json  TEXT NOT NULL,
                expires_at     TEXT,
                max_devices    INTEGER NOT NULL,
                active         INTEGER NOT NULL DEFAULT 1,
                created_at     TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS devices_v2 (
                id                 TEXT PRIMARY KEY,
                license_id         TEXT NOT NULL REFERENCES licenses_v2(id),
                public_key         TEXT NOT NULL,
                public_key_sha256  TEXT NOT NULL,
                activated_at       TEXT NOT NULL,
                last_seen          TEXT NOT NULL,
                revoked            INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_devices_v2_license
                ON devices_v2(license_id);
            CREATE TABLE IF NOT EXISTS challenges_v2 (
                id          TEXT PRIMARY KEY,
                license_id  TEXT NOT NULL REFERENCES licenses_v2(id),
                device_id   TEXT NOT NULL REFERENCES devices_v2(id),
                challenge   TEXT NOT NULL UNIQUE,
                expires_at  TEXT NOT NULL,
                consumed_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_challenges_v2_device
                ON challenges_v2(device_id, expires_at);
            CREATE TABLE IF NOT EXISTS license_audit_v2 (
                id           BIGSERIAL PRIMARY KEY,
                occurred_at  TEXT NOT NULL,
                event_type   TEXT NOT NULL,
                license_id   TEXT,
                device_id    TEXT,
                details_json TEXT NOT NULL
            )
            """
        )
        init_account_schema(connection)
        connection.commit()
        return
    connection.execute("PRAGMA foreign_keys=ON")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS licenses_v2 (
            id             TEXT PRIMARY KEY,
            key_hash       TEXT NOT NULL UNIQUE,
            key_last4      TEXT NOT NULL,
            plan           TEXT NOT NULL,
            features_json  TEXT NOT NULL,
            expires_at     TEXT,
            max_devices    INTEGER NOT NULL,
            active         INTEGER NOT NULL DEFAULT 1,
            created_at     TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS devices_v2 (
            id                 TEXT PRIMARY KEY,
            license_id         TEXT NOT NULL,
            public_key         TEXT NOT NULL,
            public_key_sha256  TEXT NOT NULL,
            activated_at       TEXT NOT NULL,
            last_seen          TEXT NOT NULL,
            revoked            INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (license_id) REFERENCES licenses_v2(id)
        );
        CREATE INDEX IF NOT EXISTS idx_devices_v2_license
            ON devices_v2(license_id);
        CREATE TABLE IF NOT EXISTS challenges_v2 (
            id          TEXT PRIMARY KEY,
            license_id  TEXT NOT NULL,
            device_id   TEXT NOT NULL,
            challenge   TEXT NOT NULL UNIQUE,
            expires_at  TEXT NOT NULL,
            consumed_at TEXT,
            FOREIGN KEY (license_id) REFERENCES licenses_v2(id),
            FOREIGN KEY (device_id) REFERENCES devices_v2(id)
        );
        CREATE INDEX IF NOT EXISTS idx_challenges_v2_device
            ON challenges_v2(device_id, expires_at);
        CREATE TABLE IF NOT EXISTS license_audit_v2 (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            occurred_at TEXT NOT NULL,
            event_type  TEXT NOT NULL,
            license_id  TEXT,
            device_id   TEXT,
            details_json TEXT NOT NULL
        );
        """
    )
    init_account_schema(connection)
    connection.commit()


def create_license(
    connection: sqlite3.Connection,
    *,
    pepper: str,
    plan: str = "lifetime",
    features: list[str] | None = None,
    expires_at: str | None = None,
    max_devices: int = 2,
    commit: bool = True,
) -> tuple[str, str]:
    if plan not in SUPPORTED_PLANS:
        raise ValueError("Piano non valido")
    if not 1 <= int(max_devices) <= 10:
        raise ValueError("Numero dispositivi non valido")
    raw_key = "TAPE-" + "-".join(secrets.token_hex(4).upper() for _ in range(4))
    license_id = store_activation_key(
        connection,
        activation_key=raw_key,
        pepper=pepper,
        plan=plan,
        features=features,
        expires_at=expires_at,
        max_devices=max_devices,
        commit=commit,
    )
    return license_id, raw_key


def store_activation_key(
    connection: sqlite3.Connection,
    *,
    activation_key: str,
    pepper: str,
    plan: str = "lifetime",
    features: list[str] | None = None,
    expires_at: str | None = None,
    max_devices: int = 2,
    active: bool = True,
    commit: bool = True,
) -> str:
    """Hash and import an existing key without ever returning it again."""
    normalized = activation_key.strip().upper()
    if not normalized or len(normalized) > 128:
        raise ValueError("Chiave di attivazione non valida")
    if plan not in SUPPORTED_PLANS:
        raise ValueError("Piano non valido")
    if not 1 <= int(max_devices) <= 10:
        raise ValueError("Numero dispositivi non valido")
    license_id = f"lic_{uuid.uuid4().hex}"
    connection.execute(
        "INSERT INTO licenses_v2 "
        "(id,key_hash,key_last4,plan,features_json,expires_at,max_devices,active,created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (
            license_id,
            _key_hash(normalized, pepper),
            normalized[-4:],
            plan,
            json.dumps(features or ["journal", "report", "market"], separators=(",", ":")),
            expires_at,
            int(max_devices),
            int(bool(active)),
            _iso(_now()),
        ),
    )
    if commit:
        connection.commit()
    return license_id


def _valid_license(connection: sqlite3.Connection, license_id: str):
    row = connection.execute(
        "SELECT * FROM licenses_v2 WHERE id=?", (license_id,)
    ).fetchone()
    if not row or not row["active"]:
        return None
    if row["expires_at"]:
        expires = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
        if expires.astimezone(timezone.utc) <= _now():
            return None
    return row


def _audit(connection, event_type: str, license_id=None, device_id=None, **details) -> None:
    connection.execute(
        "INSERT INTO license_audit_v2 "
        "(occurred_at,event_type,license_id,device_id,details_json) VALUES(?,?,?,?,?)",
        (_iso(_now()), event_type, license_id, device_id, json.dumps(details, sort_keys=True)),
    )


def row_value(row, name: str):
    """Column value, or None when the column does not exist (older schema)."""
    try:
        return row[name]
    except (KeyError, IndexError):
        return None


def _issue_lease(connection, license_row, device_row) -> str:
    private_key = _required_secret("LICENSE_SIGNING_PRIVATE_KEY_B64")
    key_id = _required_secret("LICENSE_SIGNING_KEY_ID")
    issued = _now()
    refresh_hours = min(168, max(1, int(os.environ.get("LICENSE_REFRESH_HOURS", "24"))))
    lease_days = min(30, max(1, int(os.environ.get("LICENSE_LEASE_DAYS", "7"))))
    expires = issued + timedelta(days=lease_days)
    if license_row["expires_at"]:
        subscription_expires = datetime.fromisoformat(
            license_row["expires_at"].replace("Z", "+00:00")
        )
        if subscription_expires.tzinfo is None:
            subscription_expires = subscription_expires.replace(tzinfo=timezone.utc)
        expires = min(expires, subscription_expires.astimezone(timezone.utc))
    refresh_after = min(issued + timedelta(hours=refresh_hours), expires)
    payload = {
        "protocol_version": 2,
        "audience": "tapesense-desktop",
        "license_id": license_row["id"],
        "device_id": device_row["id"],
        "device_public_key_sha256": device_row["public_key_sha256"],
        "plan": license_row["plan"],
        "features": json.loads(license_row["features_json"]),
        "issued_at": _iso(issued),
        "refresh_after": _iso(refresh_after),
        "lease_expires_at": _iso(expires),
        "token_id": f"tok_{uuid.uuid4().hex}",
    }
    account_id = row_value(license_row, "account_id")
    if account_id:
        # Informative only: clients that predate accounts ignore extra claims.
        payload["account_id"] = account_id
    return sign_lease(payload, private_key, key_id)


def _verification_keys() -> dict[str, str]:
    """Current trust key plus explicitly retained keys used during rotation."""
    private_key = _required_secret("LICENSE_SIGNING_PRIVATE_KEY_B64")
    key_id = _required_secret("LICENSE_SIGNING_KEY_ID")
    keys = {key_id: public_key_from_private_b64(private_key)}
    previous = os.environ.get("LICENSE_VERIFY_PUBLIC_KEYS_JSON", "").strip()
    if previous:
        parsed = json.loads(previous)
        if not isinstance(parsed, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in parsed.items()
        ):
            raise RuntimeError("LICENSE_VERIFY_PUBLIC_KEYS_JSON non valido")
        keys.update(parsed)
    return keys


def authenticate_bearer_lease(
    connection: sqlite3.Connection | Callable[[], sqlite3.Connection], authorization: str
) -> dict:
    """Authenticate an unexpired signed lease and its live DB bindings."""
    if not authorization.startswith("Bearer "):
        raise LicenseProtocolError(GENERIC_INVALID)
    token = authorization[7:].strip()
    payload = decode_and_verify_lease(token, _verification_keys())
    # Authenticate the signature before opening Neon. Anonymous probes and
    # forged/expired tokens must not wake a suspended compute instance.
    # sqlite3.Connection itself is callable; use the database interface to
    # distinguish an existing connection from its deferred factory.
    if not hasattr(connection, "execute"):
        connection = connection()
    lic = _valid_license(connection, payload["license_id"])
    device = connection.execute(
        "SELECT * FROM devices_v2 WHERE id=? AND license_id=? AND revoked=0",
        (payload["device_id"], payload["license_id"]),
    ).fetchone()
    if (
        not lic
        or not device
        or not hmac.compare_digest(
            device["public_key_sha256"], payload["device_public_key_sha256"]
        )
    ):
        raise LicenseProtocolError(GENERIC_INVALID)
    return payload


def create_blueprint(
    get_db: Callable[[], sqlite3.Connection],
    check_rate: Callable[[str, int, int], bool],
    **options,
) -> Blueprint:
    """Activation and renewal routes (``license_v2_routes``), kept importable here."""
    try:
        from license_server.license_v2_routes import create_blueprint as _create
    except ImportError:  # deployed side by side under /opt/license_server
        from license_v2_routes import create_blueprint as _create
    return _create(get_db, check_rate, **options)
