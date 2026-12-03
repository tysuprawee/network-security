import secrets

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import utils

SECURE_STORAGE_PAYLOAD_PREFIX = b"secure-storage-payload-v1\x00"
SECURE_STORAGE_OBJECT_PREFIX = b"secure-storage-object-v1\x00"
SECURE_STORAGE_CEK_WRAP_PREFIX = b"secure-storage-cek-wrap-v1\x00"
GRANT_PREFIX = b"secure-storage-share-grant-v1\x00"

NONCE_BYTES = 12
GCM_TAG_BYTES = 16
SIGNATURE_BYTES = 64
OBJECT_KEY_BYTES = 32
X25519_PUBLIC_KEY_BYTES = 32
WRAPPED_CEK_BYTES = OBJECT_KEY_BYTES + GCM_TAG_BYTES


def object_context(object_id, version):
    return (
        SECURE_STORAGE_OBJECT_PREFIX
        + len(object_id).to_bytes(4, "big")
        + object_id
        + version.to_bytes(8, "big")
    )


def sign_encrypt(object_id_bytes, data, private_key, *, version=1, cek=None):
    """Return the nonce, ciphertext, and signature as a blob, plus the object key."""
    if cek is None:
        cek = AESGCM.generate_key(bit_length=OBJECT_KEY_BYTES * 8)

    context = object_context(object_id_bytes, version)
    nonce = secrets.token_bytes(NONCE_BYTES)
    ciphertext = AESGCM(cek).encrypt(nonce, data, context)
    nonce_and_ciphertext = nonce + ciphertext
    signature = private_key.sign(SECURE_STORAGE_PAYLOAD_PREFIX + context + nonce_and_ciphertext)
    return nonce_and_ciphertext + signature, cek


def verify_object_signature(object_id_bytes, ciphertext, public_key, *, version=1):
    minimum_blob_size = NONCE_BYTES + GCM_TAG_BYTES + SIGNATURE_BYTES
    if not isinstance(ciphertext, bytes) or len(ciphertext) < minimum_blob_size:
        raise ValueError("invalid object ciphertext")
    context = object_context(object_id_bytes, version)
    nonce_and_ciphertext = ciphertext[:-SIGNATURE_BYTES]
    signature = ciphertext[-SIGNATURE_BYTES:]
    public_key.verify(signature, SECURE_STORAGE_PAYLOAD_PREFIX + context + nonce_and_ciphertext)


def decrypt_verify(object_id_bytes, ciphertext, cek, public_key, *, version=1):
    """Verify the signed object and return its authenticated plaintext."""
    try:
        verify_object_signature(object_id_bytes, ciphertext, public_key, version=version)
        context = object_context(object_id_bytes, version)
        nonce = ciphertext[:NONCE_BYTES]
        encrypted = ciphertext[NONCE_BYTES:-SIGNATURE_BYTES]
        plaintext = AESGCM(cek).decrypt(nonce, encrypted, context)
    except (InvalidSignature, InvalidTag, ValueError):
        return None, "object failed verification"
    return plaintext, "ok"


def sign_grant(grant, private_key):
    grant_bytes = utils.serialize_command(grant).encode("utf-8")
    return {**grant, "signature": private_key.sign(GRANT_PREFIX + grant_bytes)}


def verify_grant(grant, public_key):
    signed_fields = {key: value for key, value in grant.items() if key != "signature"}
    signature = grant.get("signature")
    if not isinstance(signature, bytes):
        raise ValueError("missing grant signature")
    message = utils.serialize_command(signed_fields).encode("utf-8")
    public_key.verify(signature, GRANT_PREFIX + message)


def wrap_cek(object_id_bytes, cek, recipient_public_keys):
    """Wrap the object key separately for each recipient using ephemeral X25519 keys."""
    assert isinstance(object_id_bytes, bytes) and len(object_id_bytes) > 0, "Object id must be bytes"
    assert isinstance(cek, bytes) and len(cek) > 0, "CEK must be bytes"
    assert isinstance(recipient_public_keys, list), "Recipient public keys must be list"
    assert all(pk is not None for pk in recipient_public_keys), "All public keys must not be None"

    headers = []
    for recipient_public_key in recipient_public_keys:
        ephemeral_private_key = x25519.X25519PrivateKey.generate()
        recipient_bytes = recipient_public_key.public_bytes_raw()
        ephemeral_bytes = ephemeral_private_key.public_key().public_bytes_raw()

        context = SECURE_STORAGE_CEK_WRAP_PREFIX + ephemeral_bytes + recipient_bytes + object_id_bytes
        shared_secret = ephemeral_private_key.exchange(recipient_public_key)
        wrapping_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=context).derive(shared_secret)

        nonce = secrets.token_bytes(NONCE_BYTES)
        wrapped_cek = AESGCM(wrapping_key).encrypt(nonce, cek, associated_data=context)

        headers.append({
            "recipient_public_key": recipient_bytes,
            "ephemeral_public_key": ephemeral_bytes,
            "nonce": nonce,
            "wrapped_cek": wrapped_cek,
        })

    return headers


def unwrap_cek(object_id_bytes, headers, private_key):
    """Unwrap the object key for this recipient, returning the key and a status message."""
    assert isinstance(object_id_bytes, bytes) and len(object_id_bytes) > 0, "Object id must be bytes"
    assert isinstance(headers, list), "Headers must be list"
    assert private_key is not None, "Private key must not be None"

    recipient_bytes = private_key.public_key().public_bytes_raw()

    for header in headers:
        if not isinstance(header, dict):
            return None, "invalid header"

        if header.get("recipient_public_key") != recipient_bytes:
            continue

        ephemeral_bytes = header.get("ephemeral_public_key")
        if not isinstance(ephemeral_bytes, bytes) or len(ephemeral_bytes) != X25519_PUBLIC_KEY_BYTES:
            return None, "invalid ephemeral bytes"
        try:
            ephemeral_public_key = x25519.X25519PublicKey.from_public_bytes(ephemeral_bytes)
            shared_secret = private_key.exchange(ephemeral_public_key)
        except ValueError:
            return None, "invalid ephemeral key"

        nonce = header.get("nonce")
        if not isinstance(nonce, bytes) or len(nonce) != NONCE_BYTES:
            return None, "invalid nonce"

        wrapped_cek = header.get("wrapped_cek")
        if not isinstance(wrapped_cek, bytes) or len(wrapped_cek) != WRAPPED_CEK_BYTES:
            return None, "invalid wrapped cek"

        context = SECURE_STORAGE_CEK_WRAP_PREFIX + ephemeral_bytes + recipient_bytes + object_id_bytes

        try:
            wrapping_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=context).derive(shared_secret)
            cek = AESGCM(wrapping_key).decrypt(nonce, wrapped_cek, associated_data=context)
        except InvalidTag:
            return None, "invalid tag"

        return cek, "ok"

    return None, "wrapped cek not found or unauthorized recipient"
