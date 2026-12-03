# Running the Secure Object Store

The secure object store for CNT 5410 Option 1 has a Python 3 server and a CLI client.
See the [implementation overview](README.md) and [security mapping](Security-mapping.md) for the project scope.

## Setup

Install the dependencies on each machine that runs the server or client.

Set up the virtual environment on macOS or Linux.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

For PowerShell, use the Windows activation script.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Local server

Generate the certificate and provision the accounts on the machine that will run the server. Each account command prompts for a password.

```bash
python make_cert.py
python server.py adduser alice
python server.py adduser bob
python server.py
```

Run the CLI in a second terminal from the repo folder.

```bash
python client.py
```

By default the server listens on `127.0.0.1:8443` and the CLI trusts `certs/cert.pem`. Use `ping` to check HTTPS, `whoami` to check your session, and `quit` to exit.

## Shared server over Tailscale

On the server laptop, get its address with `tailscale ip -4`. Give the client machines access to that laptop through Tailscale. Replace `100.x.y.z` with the server’s Tailscale IP. Reuse the existing certificate if it covers that IP. Otherwise generate and copy a new one.

```bash
python make_cert.py 100.x.y.z
cp certs/cert.pem server-cert.pem
```

Provision any accounts that are still needed, then start the server.

```bash
python server.py adduser alice
python server.py adduser bob
STORE_HOST=100.x.y.z python server.py
```

Distribute the public `server-cert.pem` from that run to each client. Keep `certs/key.pem` on the server laptop. The address in `STORE_URL` must match the IP on the certificate.

On a macOS or Linux client, start the CLI from the repo folder.

```bash
STORE_URL=https://100.x.y.z:8443 STORE_CERT=server-cert.pem python client.py
```

For a PowerShell client, set the environment variables first.

```powershell
$env:STORE_URL = "https://100.x.y.z:8443"
$env:STORE_CERT = "server-cert.pem"
python client.py
```

The CLI requires HTTPS and verifies the configured certificate. Keep the server laptop on while clients are connected.

## Two-account demo

Open two CLI sessions. Run `login alice` in one and `login bob` in the other. Both accounts register their public keys at login, so Bob must log in before Alice shares an object with him.

In Alice’s session, upload a file, download it, replace it, and share it for one minute. Use existing source files and replace `ID` with the ID printed by `upload`. Quote paths containing spaces.

```text
upload notes.txt
list
download ID alice-copy.txt
replace ID notes-updated.txt
share ID bob 1
```

In Bob’s session, list and download the shared object while the grant is active.

```text
list
download ID bob-copy.txt
```

The download contains the updated file. Verify that Bob’s attempt to `delete ID 2` is denied while the grant is active. After the grant expires, confirm that Bob’s list omits the ID and a download is denied. Alice can then run `delete ID VERSION`, using the version printed by her most recent replacement. End both sessions with `logout`.

## Sessions and data

- Sessions last 15 minutes. The first wrong password opens a five-minute window. The fifth failure in that window locks the account for 15 minutes.
- The server stores SQLite records and encrypted blobs in `server-data/`. Upgrading from plaintext session tokens preserves accounts and objects and requires users to log in again.
- The CLI stores password-encrypted private keys and version history in `client-data/`. Keep this directory to continue using the same keys and rollback protection after a restart.

## Files

| File | What it is |
| --- | --- |
| `server.py` | HTTPS server setup and account provisioning |
| `auth.py`, `object_api.py` | Sessions, object permissions, and HTTP routes |
| `client.py`, `client_state.py` | CLI, local keys, and version history |
| `crypto.py`, `utils.py` | Encryption, key wrapping, signatures, and JSON encoding |
| `database.py`, `objects.py` | SQLite schema and object ID helpers |
| `make_cert.py` | Creates a self-signed certificate for local and shared-server addresses |
