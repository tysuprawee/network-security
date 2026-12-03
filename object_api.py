import hashlib
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from flask import Blueprint, Response, abort, current_app, request

from auth import authenticated_user, valid_username
from crypto import (
    NONCE_BYTES, WRAPPED_CEK_BYTES, X25519_PUBLIC_KEY_BYTES,
    verify_grant, verify_object_signature,
)
from database import get_db
from objects import Objects, valid_version
from utils import deserialize_command, serialize_command

object_api = Blueprint("object_api", __name__)

WRAPPED_KEY_FIELDS = {
    "recipient_public_key": X25519_PUBLIC_KEY_BYTES,
    "ephemeral_public_key": X25519_PUBLIC_KEY_BYTES,
    "nonce": NONCE_BYTES,
    "wrapped_cek": WRAPPED_CEK_BYTES,
}
def read_message():
    if not request.is_json:
        abort(415, "Expected a JSON request.")
    try:
        return deserialize_command(request.get_data(as_text=True))
    except (ValueError, RecursionError):
        abort(400, "Invalid request body.")

def message(fields, status=200):
    return Response(serialize_command(fields), status=status, mimetype="application/json")


def public_keys(username):
    row = get_db().execute("SELECT signing_key, wrapping_key FROM accounts WHERE username = ?",
                           (username,)).fetchone()
    if row is None or row["signing_key"] is None:
        abort(404, "Public keys are unavailable.")
    return dict(row)


@object_api.put("/keys")
def register_keys():
    username = authenticated_user()
    body = read_message()
    signing_key = body.get("signing_key")
    wrapping_key = body.get("wrapping_key")
    if any(not isinstance(key, bytes) or len(key) != 32 for key in (signing_key, wrapping_key)):
        abort(400, "Invalid public keys.")
    db = get_db()
    with db:
        db.execute(
            "UPDATE accounts SET signing_key = ?, wrapping_key = ? WHERE username = ? AND signing_key IS NULL",
            (signing_key, wrapping_key, username),
        )
        registered = public_keys(username)
        if registered != {"signing_key": signing_key, "wrapping_key": wrapping_key}:
            abort(409, "This account already has different public keys.")
    return message(registered)


@object_api.get("/keys/<username>")
def get_keys(username):
    authenticated_user()
    return message(public_keys(username))


def validate_wrapped_key(header, recipient_key):
    if not isinstance(header, dict) or header.keys() != WRAPPED_KEY_FIELDS.keys():
        abort(400, "Invalid wrapped object key.")
    for field, expected_size in WRAPPED_KEY_FIELDS.items():
        value = header[field]
        if not isinstance(value, bytes) or len(value) != expected_size:
            abort(400, "Invalid wrapped object key.")
    if header["recipient_public_key"] != recipient_key:
        abort(400, "Wrapped object key is for a different account.")

def validate_blob(owner, object_id, version, blob):
    key = Ed25519PublicKey.from_public_bytes(public_keys(owner)["signing_key"])
    try:
        verify_object_signature(bytes.fromhex(object_id), blob, key, version=version)
    except (InvalidSignature, ValueError):
        abort(400, "Invalid object signature.")


def find_object(object_id, owner=None):
    row = get_db().execute("SELECT * FROM objects WHERE id = ? AND deleted = 0", (object_id,)).fetchone()
    if row is None or (owner is not None and row["owner"] != owner):
        abort(404, "Object not found.")
    return row

def blob_path(blob_id):
    return current_app.config["BLOB_DIR"] / blob_id


def discard_blob(path):
    try:
        path.unlink(missing_ok=True)
    except OSError:
        current_app.logger.warning("Could not remove blob %s", path.name)


def publish_blob(db, object_id, owner, version, wrapped_key, blob):
    # Keep the current blob available until the replacement commits.
    blob_id = Objects.new_id()
    path = blob_path(blob_id)
    created = False
    try:
        with path.open("xb") as output:
            created = True
            output.write(blob)
        db.execute(
            """
            INSERT INTO objects (id, owner, version, blob_id, digest, wrapped_key)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT (id) DO UPDATE SET
                version = excluded.version, blob_id = excluded.blob_id, digest = excluded.digest
            """,
            (object_id, owner, version, blob_id, hashlib.sha256(blob).digest(), wrapped_key),
        )
        db.commit()
    except Exception as error:
        if created:
            discard_blob(path)
        if isinstance(error, OSError):
            abort(503, "Object data could not be written.")
        raise


@object_api.post("/objects")
def upload():
    owner = authenticated_user()
    payload = read_message()
    object_id = payload.get("id")
    blob = payload.get("blob")
    wrapped_key = payload.get("wrapped_key")

    if not Objects.is_valid_id(object_id):
        abort(400, "Invalid object ID.")
    validate_blob(owner, object_id, 1, blob)
    validate_wrapped_key(wrapped_key, public_keys(owner)["wrapping_key"])

    db = get_db()
    with db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM objects WHERE id = ?", (object_id,)).fetchone():
            abort(409, "Object ID already exists.")
        publish_blob(db, object_id, owner, 1, serialize_command(wrapped_key), blob)
    return message({"id": object_id, "version": 1}, 201)


@object_api.get("/objects")
def list_objects():
    username = authenticated_user()
    rows = get_db().execute(
        """
        SELECT id FROM objects WHERE deleted = 0 AND (
            owner = ? OR id IN (SELECT object_id FROM grants WHERE recipient = ? AND expires_at > ?)
        ) ORDER BY id
        """,
        (username, username, int(time.time())),
    )
    return message({"objects": [row["id"] for row in rows]})


@object_api.get("/objects/<object_id>")
def download(object_id):
    username = authenticated_user()
    db = get_db()
    with db:
        # A replacement could unlink this blob while the download is reading it.
        db.execute("BEGIN IMMEDIATE")
        row = find_object(object_id)
        reply = {"id": object_id, "version": row["version"], "owner": row["owner"]}
        if row["owner"] == username:
            reply["wrapped_key"] = deserialize_command(row["wrapped_key"])
        else:
            grant_row = db.execute(
                "SELECT grant FROM grants WHERE object_id = ? AND recipient = ? AND expires_at > ?",
                (object_id, username, int(time.time())),
            ).fetchone()
            if grant_row is None:
                abort(404, "Object not found.")
            reply["grant"] = deserialize_command(grant_row["grant"])

        try:
            blob = blob_path(row["blob_id"]).read_bytes()
        except FileNotFoundError:
            abort(503, "Object data is missing.")
        except OSError:
            abort(503, "Object data is unavailable.")
        if hashlib.sha256(blob).digest() != row["digest"]:
            abort(409, "Stored object failed integrity verification.")
    return message({**reply, "blob": blob})


def require_version(row, expected_version):
    if not valid_version(expected_version):
        abort(400, "Expected a valid version.")
    if row["version"] != expected_version:
        abort(409, "Object version has changed.")

@object_api.put("/objects/<object_id>")
def replace(object_id):
    owner = authenticated_user()
    fields = read_message()
    db = get_db()
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = find_object(object_id, owner)
        require_version(row, fields.get("expected_version"))
        version = row["version"] + 1
        if not valid_version(version):
            abort(409, "Object version limit reached.")
        blob = fields.get("blob")
        validate_blob(owner, object_id, version, blob)
        publish_blob(db, object_id, owner, version, row["wrapped_key"], blob)
        discard_blob(blob_path(row["blob_id"]))
    return message({"id": object_id, "version": version})


@object_api.delete("/objects/<object_id>")
def delete(object_id):
    owner = authenticated_user()
    expected_version = read_message().get("expected_version")
    conn = get_db()
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        row = find_object(object_id, owner)
        require_version(row, expected_version)
        conn.execute("UPDATE objects SET deleted = 1 WHERE id = ?", (object_id,))
        conn.execute("DELETE FROM grants WHERE object_id = ?", (object_id,))
    discard_blob(blob_path(row["blob_id"]))
    return message({"id": object_id})

@object_api.put("/objects/<object_id>/share")
def share(object_id):
    owner = authenticated_user()
    grant = read_message()
    recipient = grant.get("recipient")
    expires_at = grant.get("expires_at")
    if (
        grant.keys() != {"id", "recipient", "permission", "expires_at", "wrapped_key", "signature"}
        or grant["id"] != object_id
        or grant["permission"] != "read"
        or not valid_username(recipient)
        or not valid_version(expires_at)
        or expires_at <= int(time.time())
    ):
        abort(400, "Invalid or expired sharing grant.")

    db = get_db()
    with db:
        db.execute("BEGIN IMMEDIATE")
        find_object(object_id, owner)
        owner_key = Ed25519PublicKey.from_public_bytes(public_keys(owner)["signing_key"])
        try:
            verify_grant(grant, owner_key)
        except (InvalidSignature, ValueError):
            abort(400, "Invalid sharing grant signature.")
        validate_wrapped_key(grant["wrapped_key"], public_keys(recipient)["wrapping_key"])
        db.execute(
            """
            INSERT INTO grants (object_id, recipient, expires_at, grant) VALUES (?, ?, ?, ?)
            ON CONFLICT (object_id, recipient) DO UPDATE SET
                expires_at = excluded.expires_at, grant = excluded.grant
            """,
            (object_id, recipient, expires_at, serialize_command(grant)),
        )
    return message({"id": object_id, "recipient": recipient, "expires_at": expires_at})