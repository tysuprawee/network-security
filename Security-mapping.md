# Secure Object Store Security Mapping

This document maps the planned security measures to the preliminary and expanded threat models. The preliminary model covers unauthenticated users, malicious account holders, and attackers on the network. The expanded model adds an attacker who can read and write the object-storage files. Both models trust the server application, its authentication and authorization state, and the public-key directory. Clients verify the server's identity and protect their private keys and local version records.

## Planned controls and threat coverage

| Security measure | What the implementation does | Preliminary threats | Expanded threats |
| --- | --- | --- | --- |
| Server-authenticated HTTPS | Use HTTPS for login and every object operation. The CLI verifies the server certificate before sending credentials, cookies, or object data. | Session hijacking, request injection or tampering, and object modification in transit. | |
| Password hashing and login limits | Store salted password hashes using a password-hashing library. Verify credentials at login and cap failed attempts per account. | Brute-force password attacks. | |
| Short-lived, revocable sessions | Issue a random token in a `Secure`, `HttpOnly`, `SameSite=Strict` cookie held in memory by the CLI. Check the session server-side on each request. Logout revokes the session and clears the cookie. | Session hijacking and replay using expired or revoked sessions. | |
| Request validation and server-side access checks | Validate request fields, derive the account from the session, and look up ownership and grants in trusted state. Check every object operation. Return only authorized IDs in listings. Restrict replacement and deletion to owners and sharing to read access. | Unauthorized object access, object modification, request injection or tampering, and metadata leakage. | Object deletion through the API. |
| Client-side authenticated encryption | Use one key per object and a fresh AES-GCM nonce on every upload or replacement. Encrypt the file bytes, filename, author, and timestamps before upload. | Metadata leakage. | Stored data exposure and stored object modification. |
| Client-side key handling and signed sharing grants | Keep private keys on the client and register public keys through the authenticated server. Store the owner's wrapped object key on the server for later downloads. For sharing, wrap the key for the recipient and sign the object ID, recipient, read permission, expiry, and wrapped key. The server verifies the grant and expiry before serving or listing the object, and the recipient verifies the grant before unwrapping the key. | Unauthorized object access, request injection or tampering, and metadata leakage. | Stored data exposure. |
| Signed objects and download verification | Sign the object ID, version, nonce, and ciphertext. On download, check the requested ID, verify the signature using the owner's registered key, and authenticate the ciphertext before writing plaintext. | Object modification. | Stored object modification and object substitution. |
| Duplicate and stale write checks | Accept each new object ID only once. Require the expected current version on replacement and deletion. Stage the replacement blob before publishing its SQLite record with a version check. | Replay attacks and object modification. | |
| Client-side version tracking | Keep the highest known version for each object locally. Update it after a verified download or confirmed upload or replacement. Reject any download below that version. | | Rollback attacks. |
| Separation of trusted state and object files | Keep accounts, sessions, public keys, ownership, and grants in trusted SQLite state. Use a separate directory with its own filesystem permissions for encrypted object files. This keeps the trusted records outside the object-storage attacker's reach. | Unauthorized object access and request tampering. | Limits the effects of storage compromise to object files. |
| Explicit deletion and missing-file handling | On authorized deletion, mark the object deleted in SQLite and remove its blob. Return an error if a blob is missing. | Replay of requests targeting a deleted object. | Object deletion. |
| Basic access logging | Record the account, operation, object ID, and outcome. Keep session tokens, filenames, and file contents out of logs. | Helps investigate session hijacking, unauthorized object access, and object modification. Reduces metadata leakage through logs. | |

## Protection limits

- A stolen live session token remains usable until it expires or is revoked. Duplicate and version checks specifically protect state-changing operations such as upload, replacement, and deletion.
- Grant expiry ends future access through the server. Recipients can retain keys and plaintext they already received.
- A storage attacker can observe ciphertext lengths and delete encrypted files. The application reports a missing blob, and the object may be unavailable.
- A client can detect an older valid version once it has a newer version in its local record.

## References

- [Implementation plan and acceptance checks](README.md)
- [Preliminary threat model, pages 1–2](annotated-prelim_threatmodel_template__1_.pdf)
- [Expanded threat model, pages 1–2](annotated-expanded_threatmodel_template%20%281%29.pdf)
