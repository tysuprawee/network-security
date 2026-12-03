# Secure Object Store

Build a Python 3 CLI and HTTPS server that let multiple users upload, list, download, replace, delete, and share objects. The server controls access. The client encrypts file contents and private metadata, verifies downloads, and remembers the latest object versions it has verified.

## Scope

This checkout contains the threat models. When the course skeleton is available, reuse its authentication, HTTPS, and version checks. Use SQLite for trusted accounts, sessions, public keys, ownership, and grants. Keep encrypted objects in a separate directory with its own filesystem permissions. The threat model trusts the server application and the SQLite state while treating the object directory as readable and writable by an attacker.

## Implementation plan

1. **Get login and the owner workflow working.** Require HTTPS with server certificate verification for login and every object request. Store salted hashes using a password-hashing library and cap failed login attempts per account. On login, issue a short-lived random token in a `Secure`, `HttpOnly`, `SameSite=Strict` cookie that the CLI holds in memory. Check the session server-side on each request. Logout revokes the session and clears the cookie. A stolen live token can be used until it expires or is revoked.

   Validate request fields and look up the account and permissions from server-side state. Enforce ownership and grants on every object operation, including listing. List only authorized object IDs so filenames can stay inside the encrypted payload. Accept each new object ID only once so a retry cannot create a second object.
2. **Encrypt and verify on the client.** Generate a key per object and use AES-GCM with a fresh nonce on each upload or replacement. Encrypt the file together with its filename, author, and timestamps. Keep private keys on the client and register public keys through the authenticated server. Sign the object ID, version, nonce, and ciphertext in an agreed format. On download, check the requested ID, verify the signature against the owner's registered key, and authenticate the ciphertext before writing any plaintext. Store the owner's wrapped object key so the owner can decrypt after restarting the CLI.
3. **Add replacement, rollback checks, and deletion.** Require the expected current version on replacement and deletion. Stage each new encrypted blob before updating its SQLite record with a version check so a stale write leaves the current object intact. Locally persist the highest known version after a verified download or a confirmed upload or replacement. Reject downloads older than that version. For owner deletion, mark the object deleted in SQLite and remove the blob. Treat a missing blob as an error. Rollback detection on the client starts once it knows a version, and deletion from storage can make an object unavailable.
4. **Add read-only sharing and basic logs.** Have the owner wrap the object key for a recipient's public key and sign a grant binding the object, recipient, read permission, expiry, and wrapped key. Check the grant and expiry on the server before listing or serving a shared object. The recipient verifies the grant before unwrapping the key and uses the same download checks as the owner. Owners handle replacement and deletion. Grant expiry ends future server access, and recipients can retain data they already received. Log the account, operation, object ID, and result without including tokens, filenames, or contents.

## Done when

- Two local accounts can demonstrate upload, list, download, replacement, deletion, and sharing over HTTPS. An expired grant blocks further access, and a recipient cannot replace or delete a shared object.
- Login sets the session cookie and logout clears it. The server rejects expired or revoked sessions, and repeated failed logins hit the configured limit. The CLI rejects an untrusted server certificate.
- A second account sees only authorized object IDs and cannot gain access by changing request fields. Repeated creates with the same ID and stale writes leave the current objects intact.
- Stored objects contain encrypted file contents and private metadata. The client rejects modified bytes, an envelope belonging to a different object, and an older valid version after it has verified a newer one. A missing blob produces a clear error.

## Source documents

- [Preliminary threat model](annotated-prelim_threatmodel_template__1_.pdf)
- [Expanded threat model](annotated-expanded_threatmodel_template%20%281%29.pdf)
