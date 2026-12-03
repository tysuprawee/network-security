import sqlite3
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519


class ClientState:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS keys (
                    username TEXT PRIMARY KEY, signing BLOB NOT NULL, wrapping BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS versions (
                    username TEXT NOT NULL, object_id TEXT NOT NULL, version INTEGER NOT NULL,
                    PRIMARY KEY (username, object_id)
                );
                """
            )

    def keypair(self, username, password):
        secret = password.encode("utf-8")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            stored = db.execute("SELECT signing, wrapping FROM keys WHERE username = ?", (username,)).fetchone()
            if stored is not None:
                return tuple(serialization.load_pem_private_key(key, password=secret) for key in stored)

            signing = ed25519.Ed25519PrivateKey.generate()
            wrapping = x25519.X25519PrivateKey.generate()
            encoded = [
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.BestAvailableEncryption(secret),
                )
                for key in (signing, wrapping)
            ]
            db.execute("INSERT INTO keys VALUES (?, ?, ?)", (username, *encoded))
            return signing, wrapping

    def remember_version(self, username, object_id, version, *, reject_older=False):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if reject_older:
                remembered = db.execute(
                    "SELECT version FROM versions WHERE username = ? AND object_id = ?", (username, object_id)
                ).fetchone()
                if remembered is not None and version < remembered[0]:
                    raise ValueError(f"Object rollback detected (received version {version}, know {remembered[0]}).")
            db.execute(
                """
                INSERT INTO versions VALUES (?, ?, ?)
                ON CONFLICT (username, object_id) DO UPDATE SET version = max(version, excluded.version)
                """,
                (username, object_id, version),
            )
