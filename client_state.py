import sqlite3
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

class ClientState:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with closing(sqlite3.connect(self.path)) as conn:
            conn.executescript(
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
            saved_keys = db.execute("SELECT signing, wrapping FROM keys WHERE username = ?",
                                    (username,)).fetchone()
            if saved_keys is not None:
                signing_pem, wrapping_pem = saved_keys
                signing = serialization.load_pem_private_key(signing_pem, password=secret)
                wrapping = serialization.load_pem_private_key(wrapping_pem, password=secret)
                return signing, wrapping

            signing = ed25519.Ed25519PrivateKey.generate()
            wrapping = x25519.X25519PrivateKey.generate()

            key_pems = []
            for key in (signing, wrapping):
                pem = key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.BestAvailableEncryption(secret),
                )
                key_pems.append(pem)
            signing_pem, wrapping_pem = key_pems
            db.execute("INSERT INTO keys VALUES (?, ?, ?)", (username, signing_pem, wrapping_pem))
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
