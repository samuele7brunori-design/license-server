"""Offline administration CLI for TapeSense licensing protocol v2."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    from license_server.db import connect_database, is_postgres
    from license_server.license_v2 import create_license, init_schema, store_activation_key
    from license_server.accounts_admin import AdminError, find_account, link_license, unlink_license
    from license_server.release_storage import (
        ReleaseStorageError,
        configured_backend,
        configured_s3_storage,
    )
except ImportError:
    from db import connect_database, is_postgres
    from license_v2 import create_license, init_schema, store_activation_key
    from accounts_admin import AdminError, find_account, link_license, unlink_license
    from release_storage import ReleaseStorageError, configured_backend, configured_s3_storage


def _database_path(value: str | None) -> Path:
    return Path(value or os.environ.get("LICENSE_DB_PATH", "licenses.db")).resolve()


def _connection(path: Path, database_url: str | None = None):
    connection = connect_database(database_url, str(path))
    init_schema(connection)
    connection.execute(
        "CREATE TABLE IF NOT EXISTS app_config (key TEXT PRIMARY KEY, value TEXT)"
    )
    connection.commit()
    return connection


@contextmanager
def _open_connection(path: Path, database_url: str | None = None):
    connection = _connection(path, database_url)
    try:
        yield connection
    except BaseException:
        connection.rollback()
        raise
    else:
        connection.commit()
    finally:
        connection.close()


def _validate_release(source: Path, version: str, notes: str) -> tuple[Path, int, str]:
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", version):
        raise ValueError("Versione non valida (usare es. 1.2.3)")
    if len(notes) > 10_000:
        raise ValueError("Note release troppo lunghe")
    source = source.resolve(strict=True)
    if not source.is_file() or source.stat().st_size < 1:
        raise ValueError("File release vuoto o non valido")
    digest = hashlib.sha256()
    with source.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return source, source.stat().st_size, digest.hexdigest()


def _store_release_metadata(
    connection,
    *,
    version: str,
    notes: str,
    backend: str,
    object_key: str,
    size: int,
    sha256: str,
) -> None:
    values = {
        "current_version": version,
        "version_notes": notes,
        "exe_filename": "TapeSense.exe",
        "release_storage_backend": backend,
        "release_object_key": object_key,
        "release_size": str(size),
        "release_sha256": sha256,
    }
    for key, value in values.items():
        connection.execute(
            "INSERT INTO app_config(key,value) VALUES(?,?) "
            "ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value",
            (key, value),
        )


def publish_release(
    connection: sqlite3.Connection,
    *,
    source: Path,
    uploads_dir: Path,
    version: str,
    notes: str,
) -> tuple[Path, str]:
    """Atomically publish an update binary and its server metadata."""
    source, size, sha256 = _validate_release(source, version, notes)
    uploads_dir.mkdir(parents=True, exist_ok=True)
    destination = uploads_dir / "TapeSense.exe"
    temporary = uploads_dir / "TapeSense.exe.tmp"
    previous = uploads_dir / "TapeSense.exe.previous"
    try:
        with source.open("rb") as incoming, temporary.open("wb") as outgoing:
            while True:
                block = incoming.read(1024 * 1024)
                if not block:
                    break
                outgoing.write(block)
            outgoing.flush()
            os.fsync(outgoing.fileno())
        previous.unlink(missing_ok=True)
        had_previous = destination.exists()
        if had_previous:
            os.replace(destination, previous)
        try:
            os.replace(temporary, destination)
            _store_release_metadata(
                connection,
                version=version,
                notes=notes,
                backend="local",
                object_key="TapeSense.exe",
                size=size,
                sha256=sha256,
            )
            connection.commit()
            previous.unlink(missing_ok=True)
        except Exception:
            connection.rollback()
            destination.unlink(missing_ok=True)
            if had_previous and previous.exists():
                os.replace(previous, destination)
            raise
    finally:
        temporary.unlink(missing_ok=True)
    return destination, sha256


def publish_release_s3(connection, *, source: Path, version: str, notes: str) -> tuple[str, str]:
    """Upload an immutable artifact, verify it, then atomically publish metadata."""
    source, size, sha256 = _validate_release(source, version, notes)
    storage = configured_s3_storage()
    object_key = storage.upload_release(
        source,
        version=version,
        sha256=sha256,
        size=size,
    )
    try:
        _store_release_metadata(
            connection,
            version=version,
            notes=notes,
            backend="s3",
            object_key=object_key,
            size=size,
            sha256=sha256,
        )
        connection.commit()
    except Exception:
        connection.rollback()
        try:
            storage.delete_release(object_key)
        except Exception:
            pass
        raise
    return object_key, sha256


def main() -> int:
    parser = argparse.ArgumentParser(description="Gestione sicura licenze TapeSense v2")
    parser.add_argument("--db", help="Percorso database (default LICENSE_DB_PATH)")
    parser.add_argument(
        "--neon",
        action="store_true",
        help="Usa PostgreSQL; richiede DATABASE_URL con input nascosto se non è nell'ambiente",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("init-schema", help="Crea o aggiorna esplicitamente lo schema database")
    create = commands.add_parser("create", help="Crea una chiave, mostrata una sola volta")
    create.add_argument("--plan", choices=("lifetime", "yearly", "monthly"), default="lifetime")
    create.add_argument("--days", type=int, help="Scadenza tra N giorni")
    create.add_argument("--max-devices", type=int, default=2)

    commands.add_parser("list", help="Elenca solo ID e ultime quattro cifre")
    revoke = commands.add_parser("revoke", help="Revoca una licenza per ID")
    revoke.add_argument("license_id")
    restore = commands.add_parser("restore", help="Riattiva una licenza per ID")
    restore.add_argument("license_id")
    device = commands.add_parser("revoke-device", help="Revoca un singolo dispositivo")
    device.add_argument("device_id")
    link = commands.add_parser("link-account", help="Collega una licenza all'account di un cliente")
    link.add_argument("license_id")
    target = link.add_mutually_exclusive_group(required=True)
    target.add_argument("--email", help="Email dell'account (il cliente deve aver già fatto l'accesso)")
    target.add_argument("--account-id")
    link.add_argument("--force", action="store_true", help="Sposta la licenza da un altro account")
    unlink = commands.add_parser("unlink-account", help="Scollega una licenza dal suo account")
    unlink.add_argument("license_id")
    migrate = commands.add_parser(
        "migrate-legacy", help="Hasha le chiavi della tabella SQLite legacy nello schema v2"
    )
    migrate.add_argument("--default-plan", choices=("lifetime", "yearly", "monthly"), default="lifetime")
    migrate.add_argument("--max-devices", type=int, default=2)
    publish = commands.add_parser(
        "publish-release", help="Pubblica atomicamente exe, versione e note"
    )
    publish.add_argument("--file", required=True, type=Path)
    publish.add_argument("--version", required=True)
    publish.add_argument("--notes", default="")

    args = parser.parse_args()
    database_url = os.environ.get("DATABASE_URL", "").strip() or None
    if args.neon and not database_url:
        database_url = getpass.getpass("Neon DATABASE_URL (input nascosto): ").strip()
        if not database_url:
            parser.error("DATABASE_URL è obbligatoria con --neon")
    if args.db and database_url:
        parser.error("Non usare --db insieme a DATABASE_URL o --neon")
    path = _database_path(args.db)
    if not database_url:
        path.parent.mkdir(parents=True, exist_ok=True)
    with _open_connection(path, database_url) as db:
        if args.command == "init-schema":
            print("Schema licensing inizializzato.")
        elif args.command == "create":
            pepper = os.environ.get("LICENSE_KEY_PEPPER", "").strip()
            if args.neon and not pepper:
                pepper = getpass.getpass("LICENSE_KEY_PEPPER (input nascosto): ").strip()
            if not pepper:
                parser.error("LICENSE_KEY_PEPPER è obbligatoria")
            expires_at = None
            if args.days is not None:
                if args.days < 1:
                    parser.error("--days deve essere positivo")
                expires_at = (datetime.now(timezone.utc) + timedelta(days=args.days)).isoformat()
            license_id, raw_key = create_license(
                db,
                pepper=pepper,
                plan=args.plan,
                expires_at=expires_at,
                max_devices=args.max_devices,
            )
            print(f"ID: {license_id}")
            print(f"CHIAVE (visibile solo ora): {raw_key}")
        elif args.command == "link-account":
            try:
                account_id = args.account_id or find_account(db, args.email)["id"]
                outcome = link_license(db, args.license_id, account_id, force=args.force)
            except AdminError as exc:
                parser.error(str(exc))
            print({"linked": "Licenza collegata.", "moved": "Licenza spostata sul nuovo account.",
                   "already_linked": "Licenza già collegata a questo account."}[outcome])
        elif args.command == "unlink-account":
            try:
                unlink_license(db, args.license_id)
            except AdminError as exc:
                parser.error(str(exc))
            print("Licenza scollegata: la chiave torna a valere da sola.")
        elif args.command == "list":
            rows = db.execute(
                "SELECT id,key_last4,plan,expires_at,max_devices,active,created_at "
                "FROM licenses_v2 ORDER BY created_at DESC"
            ).fetchall()
            for row in rows:
                status = "attiva" if row["active"] else "revocata"
                print(
                    f"{row['id']}  …{row['key_last4']}  {row['plan']}  {status}  "
                    f"devices={row['max_devices']}  expires={row['expires_at'] or 'mai'}"
                )
        elif args.command in {"revoke", "restore"}:
            active = 0 if args.command == "revoke" else 1
            cursor = db.execute(
                "UPDATE licenses_v2 SET active=? WHERE id=?", (active, args.license_id)
            )
            if cursor.rowcount != 1:
                parser.error("ID licenza non trovato")
            print("Operazione completata.")
        elif args.command == "revoke-device":
            cursor = db.execute(
                "UPDATE devices_v2 SET revoked=1 WHERE id=?", (args.device_id,)
            )
            if cursor.rowcount != 1:
                parser.error("ID dispositivo non trovato")
            print("Dispositivo revocato.")
        elif args.command == "migrate-legacy":
            if is_postgres(db):
                parser.error(
                    "migrate-legacy richiede il database SQLite originale; "
                    "non eseguirlo direttamente su Neon"
                )
            pepper = os.environ.get("LICENSE_KEY_PEPPER", "").strip()
            if not pepper:
                parser.error("LICENSE_KEY_PEPPER è obbligatoria")
            table = db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='licenses'"
            ).fetchone()
            if not table:
                parser.error("Tabella legacy 'licenses' non trovata")
            columns = {
                row["name"] for row in db.execute("PRAGMA table_info(licenses)").fetchall()
            }
            if "key" not in columns:
                parser.error("Schema legacy non riconosciuto")
            imported = skipped = 0
            for row in db.execute("SELECT * FROM licenses").fetchall():
                plan = row["plan"] if "plan" in columns and row["plan"] else args.default_plan
                expires_at = row["expires_at"] if "expires_at" in columns else None
                max_devices = (
                    row["max_machines"]
                    if "max_machines" in columns and row["max_machines"]
                    else args.max_devices
                )
                active = bool(row["active"]) if "active" in columns else not bool(
                    row["revoked"] if "revoked" in columns else 0
                )
                try:
                    store_activation_key(
                        db,
                        activation_key=row["key"],
                        pepper=pepper,
                        plan=plan if plan in {"lifetime", "yearly", "monthly"} else args.default_plan,
                        expires_at=expires_at,
                        max_devices=max_devices,
                        active=active,
                    )
                    imported += 1
                except sqlite3.IntegrityError:
                    skipped += 1
            print(f"Migrazione completata: {imported} importate, {skipped} già presenti.")
        elif args.command == "publish-release":
            try:
                backend = configured_backend()
                if backend == "s3":
                    destination, digest = publish_release_s3(
                        db,
                        source=args.file,
                        version=args.version,
                        notes=args.notes,
                    )
                else:
                    if is_postgres(db):
                        parser.error(
                            "Con PostgreSQL configurare RELEASE_STORAGE_BACKEND=s3"
                        )
                    uploads = Path(
                        os.environ.get(
                            "LICENSE_UPLOADS_DIR", str(path.parent / "uploads")
                        )
                    ).resolve()
                    destination, digest = publish_release(
                        db,
                        source=args.file,
                        uploads_dir=uploads,
                        version=args.version,
                        notes=args.notes,
                    )
            except (ReleaseStorageError, ValueError) as exc:
                parser.error(str(exc))
            print(f"Release pubblicata: {destination}")
            print(f"SHA256: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
