import hashlib
import re
import secrets
import sqlite3
import time

from flask import Blueprint, abort, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

from database import get_db

auth = Blueprint("auth", __name__)

SESSION_COOKIE = "session"
SESSION_SECONDS = 15 * 60
MAX_FAILED_LOGINS = 5
FAILURE_WINDOW_SECONDS = 5 * 60
LOCKOUT_SECONDS = 15 * 60

def valid_username(username):
    return isinstance(username, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", username) is not None

def add_user(username, password):
    if not valid_username(username):
        raise ValueError("Use 1 to 64 letters, digits, hyphens, or underscores for the username.")
    if not password or len(password) > 256:
        raise ValueError("Enter a password of 1 to 256 characters.")
    conn = get_db()
    try:
        with conn:
            conn.execute("INSERT INTO accounts (username, password_hash) VALUES (?, ?)",
                         (username, generate_password_hash(password)))
    except sqlite3.IntegrityError:
        raise ValueError(f"User {username} already exists") from None


def session_token_hash():
    cookie = request.cookies.get(SESSION_COOKIE)
    return hashlib.sha256(cookie.encode()).digest() if cookie else None


def authenticated_user():
    row = get_db().execute(
        "SELECT username FROM sessions WHERE token_hash = ? AND expires_at > ?",
        (session_token_hash(), time.time()),
    ).fetchone()
    if row is None:
        abort(401, "login required")
    return row["username"]


def active_failures(account, now):
    if account["retry_after"] <= now:
        return 0
    return account["failed_logins"]


def record_failure(db, user, failures, now):
    deadline = user["retry_after"]
    # Count from the first miss and keep that deadline up to lockout.
    if failures == MAX_FAILED_LOGINS:
        deadline = now + LOCKOUT_SECONDS
    elif failures == 1:
        deadline = now + FAILURE_WINDOW_SECONDS
    db.execute(
        "UPDATE accounts SET failed_logins = ?, retry_after = ? WHERE username = ?",
        (failures, deadline, user["username"]),
    )


@auth.post("/login")
def login():
    creds = request.get_json(silent=True)
    if not isinstance(creds, dict):
        creds = {}
    username = creds.get("username")
    password = creds.get("password")
    if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
        return jsonify(error="username and password required"), 400

    db = get_db()
    user_sql = "SELECT * FROM accounts WHERE username = ?"
    user = db.execute(user_sql, (username,)).fetchone()
    if user is None:
        return jsonify(error="invalid username or password"), 401
    if active_failures(user, time.time()) >= MAX_FAILED_LOGINS:
        return jsonify(error="too many failed logins, try again later"), 429
    password_hash = user["password_hash"]
    password_ok = check_password_hash(password_hash, password)

    with db:
        # Another login can change the account while we hash outside the write lock.
        db.execute("BEGIN IMMEDIATE")
        now = int(time.time())
        user = db.execute(user_sql, (username,)).fetchone()
        if user is None or user["password_hash"] != password_hash:
            return jsonify(error="invalid username or password"), 401

        failures = active_failures(user, now)
        if failures >= MAX_FAILED_LOGINS:
            return jsonify(error="too many failed logins, try again later"), 429

        if not password_ok:
            record_failure(db, user, failures + 1, now)
            return jsonify(error="invalid username or password"), 401

        db.execute("UPDATE accounts SET failed_logins = 0, retry_after = 0 WHERE username = ?", (username,))
        # Rotate this browser's session and keep other active sessions.
        db.execute("DELETE FROM sessions WHERE expires_at <= ? OR token_hash = ?", (now, session_token_hash()))
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).digest()
        db.execute(
            "INSERT INTO sessions (token_hash, username, expires_at) VALUES (?, ?, ?)",
            (token_hash, username, now + SESSION_SECONDS),
        )

    response = jsonify(username=username)
    response.set_cookie(SESSION_COOKIE, token, max_age=SESSION_SECONDS,
                        secure=True, httponly=True, samesite="Strict")
    return response

@auth.post("/logout")
def logout():
    token_hash = session_token_hash()
    if token_hash is not None:
        db = get_db()
        with db:
            db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
    resp = jsonify(ok=True)
    resp.delete_cookie(SESSION_COOKIE, secure=True, httponly=True, samesite="Strict")
    return resp


@auth.get("/whoami")
def whoami():
    return jsonify(username=authenticated_user())
