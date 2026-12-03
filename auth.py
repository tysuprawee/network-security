# Secure object store - auth.py
# Login, logout and sessions (issue #2).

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
    db = get_db()
    try:
        with db:
            # Werkzeug generates a random salt and hashes with scrypt.
            db.execute("INSERT INTO accounts (username, password_hash) VALUES (?, ?)",
                       (username, generate_password_hash(password)))
    except sqlite3.IntegrityError:
        raise ValueError(f"User {username} already exists") from None


def session_token_hash():
    token = request.cookies.get(SESSION_COOKIE)
    return hashlib.sha256(token.encode()).digest() if token else None


def authenticated_user():
    """Return the logged-in username. Without a valid, unexpired server-side session, stop with 401."""
    row = get_db().execute(
        "SELECT username FROM sessions WHERE token_hash = ? AND expires_at > ?",
        (session_token_hash(), time.time()),
    ).fetchone()
    if row is None:
        abort(401, "login required")
    return row["username"]


def recent_failures(user, now):
    return user["failed_logins"] if user["retry_after"] > now else 0


@auth.post("/login")
def login():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        body = {}
    username, password = body.get("username"), body.get("password")
    if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
        return jsonify(error="username and password required"), 400

    db = get_db()
    user = db.execute("SELECT * FROM accounts WHERE username = ?", (username,)).fetchone()
    if user is None:
        return jsonify(error="invalid username or password"), 401
    if recent_failures(user, time.time()) >= MAX_FAILED_LOGINS:
        return jsonify(error="too many failed logins, try again later"), 429
    password_hash = user["password_hash"]
    valid_password = check_password_hash(password_hash, password)

    with db:
        # Recheck under the write lock after the expensive password verification.
        db.execute("BEGIN IMMEDIATE")
        now = int(time.time())
        user = db.execute("SELECT * FROM accounts WHERE username = ?", (username,)).fetchone()
        if user is None or user["password_hash"] != password_hash:
            return jsonify(error="invalid username or password"), 401

        retry_after = user["retry_after"]
        failures = recent_failures(user, now)
        if failures >= MAX_FAILED_LOGINS:
            return jsonify(error="too many failed logins, try again later"), 429

        if not valid_password:
            failures += 1
            if failures == MAX_FAILED_LOGINS:
                retry_after = now + LOCKOUT_SECONDS
            elif failures == 1:
                retry_after = now + FAILURE_WINDOW_SECONDS
            db.execute(
                "UPDATE accounts SET failed_logins = ?, retry_after = ? WHERE username = ?",
                (failures, retry_after, username),
            )
            return jsonify(error="invalid username or password"), 401

        db.execute("UPDATE accounts SET failed_logins = 0, retry_after = 0 WHERE username = ?", (username,))
        db.execute("DELETE FROM sessions WHERE expires_at <= ? OR token_hash = ?", (now, session_token_hash()))
        token = secrets.token_urlsafe(32)
        db.execute(
            "INSERT INTO sessions (token_hash, username, expires_at) VALUES (?, ?, ?)",
            (hashlib.sha256(token.encode()).digest(), username, now + SESSION_SECONDS),
        )

    resp = jsonify(username=username)
    resp.set_cookie(SESSION_COOKIE, token, max_age=SESSION_SECONDS,
                    secure=True, httponly=True, samesite="Strict")
    return resp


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
