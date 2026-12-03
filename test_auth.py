import hashlib
import tempfile
import unittest
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from auth import FAILURE_WINDOW_SECONDS, LOCKOUT_SECONDS, MAX_FAILED_LOGINS, SESSION_COOKIE, add_user
from client import Client
from database import SCHEMA, connect, get_db
from server import create_app


BASE_URL = "https://127.0.0.1"
PASSWORD = "alice test password"


def login(browser, password=PASSWORD):
    return browser.post("/api/login", base_url=BASE_URL, json={"username": "alice", "password": password})


class AuthTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.app = create_app(self.root / "server")
        with self.app.app_context():
            add_user("alice", PASSWORD)

    def test_lockout_counts_only_recent_failures(self):
        browser = self.app.test_client()
        now = 1_000_000
        with patch("auth.time", SimpleNamespace(time=lambda: now)):
            for _ in range(MAX_FAILED_LOGINS):
                self.assertEqual(login(browser, "wrong").status_code, 401)
                now += FAILURE_WINDOW_SECONDS
            self.assertEqual(login(browser).status_code, 200)

            for _ in range(MAX_FAILED_LOGINS - 1):
                self.assertEqual(login(browser, "wrong").status_code, 401)
            now += FAILURE_WINDOW_SECONDS - 1
            self.assertEqual(login(browser, "wrong").status_code, 401)
            now += LOCKOUT_SECONDS - 1
            self.assertEqual(login(browser).status_code, 429)
            now += 1
            self.assertEqual(login(browser, "wrong").status_code, 401)
            self.assertEqual(login(browser).status_code, 200)

    def test_parallel_login_attempts_respect_limit(self):
        attempts = MAX_FAILED_LOGINS + 2
        password_checks = Barrier(attempts)

        def wrong_password(*_):
            password_checks.wait(timeout=5)
            return False

        def try_login(_):
            return login(self.app.test_client(), "wrong").status_code

        with patch("auth.check_password_hash", side_effect=wrong_password):
            with ThreadPoolExecutor(max_workers=attempts) as workers:
                statuses = Counter(workers.map(try_login, range(attempts)))
        self.assertEqual(statuses, {401: MAX_FAILED_LOGINS, 429: 2})

    def test_session_is_hashed_rotated_and_revoked(self):
        browser = self.app.test_client()
        self.assertEqual(login(browser).status_code, 200)
        first = browser.get_cookie(SESSION_COOKIE, domain="127.0.0.1").value
        self.assertEqual(login(browser).status_code, 200)
        second = browser.get_cookie(SESSION_COOKIE, domain="127.0.0.1").value
        self.assertNotEqual(first, second)

        with self.app.app_context():
            hashes = [row["token_hash"] for row in get_db().execute("SELECT token_hash FROM sessions")]
        self.assertEqual(hashes, [hashlib.sha256(second.encode()).digest()])

        browser.post("/api/logout", base_url=BASE_URL)
        former_session = self.app.test_client(use_cookies=False)
        for token in (first, second):
            response = former_session.get(
                "/api/whoami", base_url=BASE_URL, headers={"Cookie": f"{SESSION_COOKIE}={token}"},
            )
            self.assertEqual(response.status_code, 401)

    def test_upgrade_keeps_objects_and_revokes_plaintext_sessions(self):
        legacy = self.root / "legacy"
        legacy.mkdir()
        old_schema = (
            SCHEMA.replace("retry_after INTEGER", "last_failed_at REAL")
            .replace("token_hash BLOB", "token TEXT")
        )
        with closing(connect(legacy / "store.sqlite3")) as db, db:
            db.executescript(old_schema)
            db.execute(
                "INSERT INTO accounts (username, password_hash, failed_logins) VALUES (?, ?, ?)",
                ("alice", generate_password_hash(PASSWORD), MAX_FAILED_LOGINS),
            )
            db.execute("INSERT INTO sessions VALUES (?, ?, ?)", ("old-token", "alice", 2**32))
            db.execute(
                "INSERT INTO objects VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("existing-object", "alice", 2, "blob-id", b"digest", "wrapped-key", 0),
            )

        upgraded = create_app(legacy)
        former_session = upgraded.test_client(use_cookies=False)
        response = former_session.get(
            "/api/whoami", base_url=BASE_URL, headers={"Cookie": f"{SESSION_COOKIE}=old-token"},
        )
        self.assertEqual(response.status_code, 401)
        browser = upgraded.test_client()
        self.assertEqual(login(browser).status_code, 200)
        self.assertEqual(browser.get("/api/objects", base_url=BASE_URL).json, {"objects": ["existing-object"]})

    def test_client_rejects_insecure_settings_before_opening_state(self):
        state_file = self.root / "client.sqlite3"
        for url in ("http://server:8443", "https:///path", "https://user@server:8443"):
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "HTTPS server URL"):
                Client(url, state_file=state_file)
        with self.assertRaisesRegex(ValueError, "STORE_CERT"):
            Client("https://server:8443", cert_file="", state_file=state_file)
        self.assertFalse(state_file.exists())
