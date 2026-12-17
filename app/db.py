"""Accès SQLite : schéma et connexions.

Base unique `app.db` dans le volume `/data` (sauvegardé par la routine Shield).
"""
from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL DEFAULT 'user',
    is_active     INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT    NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS wallets (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id        INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    address        TEXT    NOT NULL UNIQUE,
    label          TEXT,
    seed_encrypted BLOB    NOT NULL,
    created_at     TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS transfers (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recipient       TEXT    NOT NULL,
    label           TEXT,
    amount          INTEGER NOT NULL,               -- centièmes, ou DU si unit='ud'
    unit            TEXT    NOT NULL DEFAULT 'g1',  -- 'g1' | 'ud'
    periodicity     TEXT    NOT NULL,               -- 'monthly' | 'weekly' | 'daily'
    day_of_month    INTEGER,                        -- 1..28 (monthly)
    weekday         INTEGER,                        -- 0=lundi (weekly)
    every_n_days    INTEGER,                        -- daily
    start_date      TEXT    NOT NULL,
    end_date        TEXT,
    max_occurrences INTEGER,
    keep_alive      INTEGER NOT NULL DEFAULT 1,
    is_active       INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT    NOT NULL,
    created_by      TEXT
);

CREATE TABLE IF NOT EXISTS executions (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    transfer_id    INTEGER NOT NULL REFERENCES transfers(id) ON DELETE CASCADE,
    due_date       TEXT    NOT NULL,
    status         TEXT    NOT NULL,   -- dry_run | ok | insufficient | error | skipped
    amount         INTEGER,
    unit           TEXT,
    tx_hash        TEXT,
    message        TEXT,
    balance_before INTEGER,
    executed_at    TEXT    NOT NULL,
    trigger_source TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    at     TEXT NOT NULL,
    actor  TEXT,
    action TEXT NOT NULL,
    detail TEXT
);

-- ── Invitations par e-mail (inscription « Option B ») ──────────────────────
-- Le jeton n'est JAMAIS stocké en clair : seul son SHA-256 l'est. Il est à
-- usage unique (used_at) et à durée de vie limitée (expires_at, 48 h).
CREATE TABLE IF NOT EXISTS invitations (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT    NOT NULL UNIQUE,
    email      TEXT    NOT NULL,
    role       TEXT    NOT NULL DEFAULT 'user',
    created_at TEXT    NOT NULL,
    expires_at TEXT    NOT NULL,
    used_at    TEXT,
    revoked_at TEXT,
    created_by TEXT,
    note       TEXT
);

-- ── Réinitialisation de mot de passe (« Mot de passe oublié ? ») ───────────
-- Même principe : jeton haché, usage unique, validité 1 h.
CREATE TABLE IF NOT EXISTS password_resets (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT    NOT NULL UNIQUE,
    created_at TEXT    NOT NULL,
    expires_at TEXT    NOT NULL,
    used_at    TEXT,
    ip         TEXT
);

-- ── Nœuds RPC Ğ1 : roue de secours (cf. app/nodes.py) ──────────────────────
-- Liste ORDONNÉE : `position` fixe l'ordre d'essai. Amorcée depuis la variable
-- `RPC_NODES` au premier démarrage, puis modifiable depuis l'interface
-- d'administration (/admin/nodes). `latency_ms`/`last_error` alimentent
-- l'affichage de l'état de chaque nœud.
CREATE TABLE IF NOT EXISTS rpc_nodes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    url        TEXT    NOT NULL UNIQUE,
    position   INTEGER NOT NULL DEFAULT 0,
    is_enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT    NOT NULL,
    last_ok_at TEXT,
    last_error TEXT,
    latency_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_rpc_nodes_position ON rpc_nodes(position);
CREATE INDEX IF NOT EXISTS idx_exec_transfer ON executions(transfer_id, due_date DESC);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at DESC);
CREATE INDEX IF NOT EXISTS idx_invitations_email ON invitations(email);
CREATE INDEX IF NOT EXISTS idx_invitations_created ON invitations(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_resets_user ON password_resets(user_id);
CREATE INDEX IF NOT EXISTS idx_resets_created ON password_resets(created_at DESC);

-- IDEMPOTENCE : un seul succès par (virement, échéance). Les simulations et les
-- échecs n'y figurent pas, afin qu'un rejeu reste possible après un échec.
CREATE UNIQUE INDEX IF NOT EXISTS ux_exec_ok
    ON executions(transfer_id, due_date) WHERE status = 'ok';
"""


def db_path() -> Path:
    directory = Path(os.environ.get("DATA_DIR", "/data"))
    directory.mkdir(parents=True, exist_ok=True)
    return directory / "app.db"


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(db_path(), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        migrate(conn)


# ── Migrations additives (idempotentes) ────────────────────────────────────
# La base existante contient déjà `users` sans colonne `email` : `CREATE TABLE
# IF NOT EXISTS` ne la modifierait pas. On ajoute donc la colonne par ALTER,
# après contrôle de `PRAGMA table_info` — rejouable sans erreur.
MIGRATIONS: tuple[tuple[str, str, str], ...] = (
    ("users", "email", "ALTER TABLE users ADD COLUMN email TEXT"),
    # Libellé RÉSOLU (balises remplacées) au moment de l'exécution ; le modèle
    # avec ses balises reste dans `transfers.label`.
    ("executions", "label", "ALTER TABLE executions ADD COLUMN label TEXT"),
)

# Index portant sur des colonnes migrées : créés APRÈS les ALTER.
POST_MIGRATION_INDEXES: tuple[str, ...] = (
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_users_email"
    " ON users(lower(email)) WHERE email IS NOT NULL AND email <> ''",
)


def migrate(conn: sqlite3.Connection) -> list[str]:
    """Applique les migrations manquantes ; retourne la liste de celles posées."""
    applied: list[str] = []
    for table, column, ddl in MIGRATIONS:
        existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in existing:
            conn.execute(ddl)
            applied.append(f"{table}.{column}")
    for statement in POST_MIGRATION_INDEXES:
        conn.execute(statement)
    return applied


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def iso_after(hours: float) -> str:
    """Horodatage ISO (UTC) dans `hours` heures — bornes d'expiration."""
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat(timespec="seconds")


def is_expired(expires_at: str | None) -> bool:
    if not expires_at:
        return True
    try:
        deadline = datetime.fromisoformat(expires_at)
    except ValueError:
        return True
    if deadline.tzinfo is None:
        deadline = deadline.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) >= deadline


def audit(conn: sqlite3.Connection, actor: str | None, action: str, detail: str = "") -> None:
    conn.execute(
        "INSERT INTO audit_log (at, actor, action, detail) VALUES (?, ?, ?, ?)",
        (now_iso(), actor, action, detail),
    )
