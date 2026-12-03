import sqlite3
from contextlib import closing
from pathlib import Path

from flask import current_app, g


SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    retry_after INTEGER NOT NULL DEFAULT 0,
    signing_key BLOB,
    wrapping_key BLOB
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash BLOB PRIMARY KEY,
    username TEXT NOT NULL REFERENCES accounts(username),
    expires_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS objects (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL REFERENCES accounts(username),
    version INTEGER NOT NULL,
    blob_id TEXT NOT NULL,
    digest BLOB NOT NULL,
    wrapped_key TEXT NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS grants (
    object_id TEXT NOT NULL REFERENCES objects(id),
    recipient TEXT NOT NULL REFERENCES accounts(username),
    expires_at INTEGER NOT NULL,
    grant TEXT NOT NULL,
    PRIMARY KEY (object_id, recipient)
);
"""


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def init_database(app, data_dir):
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    blob_dir = data_dir / "objects"
    blob_dir.mkdir(exist_ok=True, mode=0o700)
    app.config.update(DATABASE=data_dir / "store.sqlite3", BLOB_DIR=blob_dir)
    with closing(connect(app.config["DATABASE"])) as db:
        db.executescript(SCHEMA)
        upgrade_auth_schema(db)
    app.teardown_appcontext(close_db)


def upgrade_auth_schema(db):
    with db:
        db.execute("BEGIN IMMEDIATE")
        account_columns = {row["name"] for row in db.execute("PRAGMA table_info(accounts)")}
        if "retry_after" not in account_columns:
            db.execute("ALTER TABLE accounts ADD COLUMN retry_after INTEGER NOT NULL DEFAULT 0")
            db.execute("UPDATE accounts SET failed_logins = 0")

        session_columns = {row["name"] for row in db.execute("PRAGMA table_info(sessions)")}
        if "token" in session_columns:
            # Revoke old tokens in case the plaintext values were copied from the database.
            db.execute("DELETE FROM sessions")
            db.execute("ALTER TABLE sessions RENAME COLUMN token TO token_hash")


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(_error):
    db = g.pop("db", None)
    if db is not None:
        db.close()
