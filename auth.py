# Secure object store - auth.py
# Login, logout and sessions (issue #2).

import re
import secrets
import sqlite3
import time

from flask import Blueprint, abort, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

from database import get_db

auth = Blueprint("auth", __name__)

SESSION_COOKIE = "session"
SESSION_SECONDS = 15 * 60      # sessions are short-lived
MAX_FAILED_LOGINS = 5          # per account
LOCKOUT_SECONDS = 15 * 60      # wait after hitting the limit


def valid_username(username):
    """Used by object_api to check share recipients."""
    return isinstance(username, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", username)


def add_user(username, password):
    if not username or not password:
        raise ValueError("Username and password must be non-empty")
    db = get_db()
    try:
        with db:
            # Werkzeug generates a random salt and hashes with scrypt.
            db.execute("INSERT INTO accounts (username, password_hash) VALUES (?, ?)",
                       (username, generate_password_hash(password)))
    except sqlite3.IntegrityError:
        raise ValueError(f"User {username} already exists") from None


def authenticated_user():
    """Return the logged-in username. Without a valid, unexpired server-side session, stop with 401."""
    token = request.cookies.get(SESSION_COOKIE)
    row = get_db().execute("SELECT username FROM sessions WHERE token = ? AND expires_at > ?",
                           (token or "", time.time())).fetchone()
    if row is None:
        abort(401, "login required")
    return row["username"]


@auth.post("/login")
def login():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        body = {}
    username, password = body.get("username"), body.get("password")
    if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
        return jsonify(error="username and password required"), 400

    now = time.time()
    db = get_db()
    with db:
        user = db.execute("SELECT * FROM accounts WHERE username = ?", (username,)).fetchone()
        if user is None:
            return jsonify(error="invalid username or password"), 401

        if user["failed_logins"] >= MAX_FAILED_LOGINS and now - user["last_failed_at"] < LOCKOUT_SECONDS:
            return jsonify(error="too many failed logins, try again later"), 429

        if not check_password_hash(user["password_hash"], password):
            db.execute("UPDATE accounts SET failed_logins = failed_logins + 1, last_failed_at = ? WHERE username = ?",
                       (now, username))
            return jsonify(error="invalid username or password"), 401

        db.execute("UPDATE accounts SET failed_logins = 0 WHERE username = ?", (username,))
        token = secrets.token_urlsafe(32)
        db.execute("INSERT INTO sessions (token, username, expires_at) VALUES (?, ?, ?)",
                   (token, username, now + SESSION_SECONDS))

    resp = jsonify(username=username)
    resp.set_cookie(SESSION_COOKIE, token, max_age=SESSION_SECONDS,
                    secure=True, httponly=True, samesite="Strict")
    return resp


@auth.post("/logout")
def logout():
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        db = get_db()
        with db:
            db.execute("DELETE FROM sessions WHERE token = ?", (token,))
    resp = jsonify(ok=True)
    resp.delete_cookie(SESSION_COOKIE, secure=True, httponly=True, samesite="Strict")
    return resp


@auth.get("/whoami")
def whoami():
    return jsonify(username=authenticated_user())
