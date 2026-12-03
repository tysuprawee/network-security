import hashlib
import re
import secrets
import time

from flask import Blueprint, abort, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

from database import get_db


auth = Blueprint("auth", __name__)
COOKIE_NAME = "session"
SESSION_SECONDS = 30 * 60
LOGIN_LIMIT = 5
LOGIN_WINDOW = 5 * 60


def valid_username(username):
    return isinstance(username, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", username)


def add_user(username, password):
    if not valid_username(username):
        raise ValueError("Use 1 to 64 letters, digits, hyphens, or underscores for the username.")
    if not password or len(password) > 256:
        raise ValueError("Enter a password of 1 to 256 characters.")
    db = get_db()
    with db:
        result = db.execute(
            "INSERT OR IGNORE INTO accounts (username, password_hash) VALUES (?, ?)",
            (username, generate_password_hash(password)),
        )
        if result.rowcount == 0:
            raise ValueError("That account already exists.")


def session_hash():
    token = request.cookies.get(COOKIE_NAME)
    if token:
        return hashlib.sha256(token.encode()).digest()
    return None


def authenticated_user():
    account = get_db().execute(
        "SELECT username FROM sessions WHERE token_hash = ? AND expires_at > ?",
        (session_hash(), int(time.time())),
    ).fetchone()
    if account is None:
        abort(401, "Log in first.")
    return account["username"]


@auth.post("/login")
def login():
    credentials = request.get_json(silent=True)
    if not isinstance(credentials, dict):
        abort(400, "Username and password are required.")
    username, password = credentials.get("username"), credentials.get("password")
    if not valid_username(username) or not isinstance(password, str) or not 0 < len(password) <= 256:
        abort(400, "Invalid username or password.")

    db = get_db()
    now = int(time.time())
    with db:
        db.execute("BEGIN IMMEDIATE")
        account = db.execute("SELECT * FROM accounts WHERE username = ?", (username,)).fetchone()
        if account is None:
            abort(401, "Invalid username or password.")
        failures = account["failed_logins"] if account["retry_after"] > now else 0
        if failures >= LOGIN_LIMIT:
            abort(429, "Too many login attempts. Try again later.")

        valid_password = check_password_hash(account["password_hash"], password)
        if valid_password:
            token = secrets.token_urlsafe(32)
            db.execute("UPDATE accounts SET failed_logins = 0, retry_after = 0 WHERE username = ?", (username,))
            db.execute("DELETE FROM sessions WHERE expires_at <= ? OR token_hash = ?", (now, session_hash()))
            db.execute(
                "INSERT INTO sessions VALUES (?, ?, ?)",
                (hashlib.sha256(token.encode()).digest(), username, now + SESSION_SECONDS),
            )
        else:
            retry_after = account["retry_after"] if failures else now + LOGIN_WINDOW
            db.execute(
                "UPDATE accounts SET failed_logins = ?, retry_after = ? WHERE username = ?",
                (failures + 1, retry_after, username),
            )

    if not valid_password:
        abort(401, "Invalid username or password.")
    response = jsonify(username=username)
    response.set_cookie(COOKIE_NAME, token, max_age=SESSION_SECONDS, secure=True, httponly=True, samesite="Strict")
    return response


@auth.post("/logout")
def logout():
    db = get_db()
    with db:
        db.execute("DELETE FROM sessions WHERE token_hash = ?", (session_hash(),))
    response = jsonify(ok=True)
    response.delete_cookie(COOKIE_NAME, secure=True, httponly=True, samesite="Strict")
    return response
