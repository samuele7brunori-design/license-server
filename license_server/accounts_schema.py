"""Account tables and the columns accounts add to licenses and devices.

Idempotent: safe to run at every SQLite start and as the explicit PostgreSQL
deployment step (``manage_v2 init-schema``). Nothing here runs on a request.

- ``accounts``: our own stable id (``acc_…``), never the email: the email can
  change, the id is what licenses and (later) the encrypted backup key to.
- ``account_identities``: how someone signs in (provider + subject, e.g. the
  Firebase uid). A different identity provider can be added later without
  touching licenses or clients.
- ``licenses_v2.account_id``: at most one owning account per license.
- ``devices_v2.label``: a readable computer name for the device list.
"""
from __future__ import annotations

_ACCOUNT_TABLES = (
    """
    CREATE TABLE IF NOT EXISTS accounts (
        id                TEXT PRIMARY KEY,
        email             TEXT NOT NULL,
        email_verified    INTEGER NOT NULL DEFAULT 0,
        created_at        TEXT NOT NULL,
        last_login_at     TEXT,
        deleted_at        TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS account_identities (
        account_id     TEXT NOT NULL REFERENCES accounts(id),
        provider       TEXT NOT NULL,
        subject        TEXT NOT NULL,
        email_at_link  TEXT NOT NULL DEFAULT '',
        created_at     TEXT NOT NULL,
        last_login_at  TEXT,
        PRIMARY KEY (provider, subject)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_account_identities_account ON account_identities(account_id)",
)

_ADDED_COLUMNS = (
    ("licenses_v2", "account_id", "TEXT REFERENCES accounts(id)"),
    ("licenses_v2", "linked_at", "TEXT"),
    ("devices_v2", "label", "TEXT NOT NULL DEFAULT ''"),
    ("devices_v2", "released_at", "TEXT"),
)


def _sqlite_columns(connection, table: str) -> set[str]:
    return {row[1] for row in connection.execute(f"PRAGMA table_info({table})").fetchall()}


def init_account_schema(connection) -> None:
    """Create account tables and add account columns. The caller commits."""
    postgres = bool(getattr(connection, "is_postgres", False))
    for statement in _ACCOUNT_TABLES:
        connection.execute(statement)
    for table, column, definition in _ADDED_COLUMNS:
        if postgres:
            connection.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {definition}")
        elif column not in _sqlite_columns(connection, table):
            connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_licenses_v2_account ON licenses_v2(account_id)")
