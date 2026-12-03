# Secure Object Store

A Python 3 CLI and HTTPS server for uploading, listing, downloading, replacing, deleting, and sharing objects. The server controls access. The client encrypts file contents and private metadata, verifies downloads, and remembers the latest known version of each object.

[Setup, Tailscale configuration, and the two-account demo](README2.md)

## Implementation

- **Login and access control.** The CLI verifies the server certificate over HTTPS. The server stores salted password hashes and revocable session token hashes. Login issues a 15-minute cookie with `Secure`, `HttpOnly`, and `SameSite=Strict`. Five failed attempts in a five-minute window lock the account for 15 minutes. The server checks ownership or active grants on every object operation and lists only authorized IDs.
- **Encrypted objects.** The CLI uses one AES-GCM key per object and a fresh nonce per version. The encrypted payload contains the bytes, filename, author, and timestamps. The client signs the object ID, version, nonce, and ciphertext. Downloads verify the owner’s signature and authenticate the ciphertext before saving plaintext. Private keys and version records stay in local client state.
- **Replacement and deletion.** The server accepts each object ID once and checks the expected version on replacement or deletion. A replacement stages a new blob before publishing the updated record in SQLite. The client rejects signed objects older than the version in its local history. Deletion marks the object deleted and attempts to remove its blob.
- **Read-only sharing.** The owner wraps the object key for the recipient and signs a grant covering the recipient, object, permission, expiry, and wrapped key. The server verifies the grant when saving it and checks expiry on access. The recipient verifies the grant before unwrapping the key.

## Verification

Follow the [two-account demo](README2.md#two-account-demo) to exercise the encrypted workflow, owner permissions, sharing expiry, and deletion. It works against a local server or the [shared server over Tailscale](README2.md#shared-server-over-tailscale).

There are also a few small tests for login failures, session cleanup, encryption tampering, and key wrapping:

```bash
python -m unittest
```

## Threat model

The model trusts the server application and its SQLite records, including the public-key directory. It treats the separate object directory as readable and writable by an attacker. [Security controls and their limits](Security-mapping.md)

- [Preliminary threat model](annotated-prelim_threatmodel_template__1_.pdf)
- [Expanded threat model](annotated-expanded_threatmodel_template%20%281%29.pdf)
