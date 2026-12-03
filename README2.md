# network-security

Secure object store for CNT 5410 (Option 1): a Python 3 server and a CLI client.
The spec is in the GitHub issues (#1–#7). The threat models are the two PDFs in this folder.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python make_cert.py
```

`make_cert.py` writes `certs/cert.pem` and `certs/key.pem`. Each person runs it once on their own machine; `certs/` is not committed.

## Run

Create accounts on the server machine before starting the server (each asks for a password):

```bash
python server.py adduser alice
python server.py adduser bob
```

Start the server, then the CLI in a second terminal:

```bash
python server.py
```

```bash
python client.py
```

In the CLI, `ping` checks the HTTPS connection, `whoami` shows the logged-in account, and `quit` exits.
Sessions last 15 minutes. The first wrong password opens a five-minute window. The fifth failure in that window locks the account for 15 minutes. Once the lock expires, the next attempt starts with a fresh count.
You can also open https://127.0.0.1:8443 in a browser; it will warn about the self-signed certificate.

### Object commands

Open a CLI session for each account and log in once to register its public keys.
Replace `ID` with the object ID printed by `upload`. Quote paths that contain spaces.

```text
login alice
upload notes.txt
list
download ID notes-copy.txt
replace ID notes-updated.txt
share ID bob 15
delete ID 2
logout
```

The sharing duration is in minutes. Bob can list and download the shared object
until the grant expires. The number passed to `delete` is the expected current
version, which upload, download, and replace print.

The server keeps SQLite records and encrypted object files in `server-data/`.
On upgrade from the version that stored plaintext session tokens, the server preserves accounts and objects and asks users to log in again.
The CLI keeps password-encrypted private keys and its version history in
`client-data/`. Keep that directory to continue using the same keys and version
history after restarting the CLI.

Run the HTTPS integration tests with `python -m unittest -v`.

## Shared server over Tailscale

One laptop runs the server. Everyone else reaches it through Tailscale, a free private network between devices, from any Wi-Fi.

Everyone installs Tailscale (https://tailscale.com/download) and signs in. The server owner then shares the server laptop with each person in the Tailscale admin console (Machines → the laptop → Share).

On the server laptop, find its Tailscale IP (`tailscale ip -4`, or the Tailscale menu bar icon), then:

```bash
python make_cert.py <tailscale-ip>
cp certs/cert.pem server-cert.pem
STORE_HOST=<tailscale-ip> caffeinate -i python server.py
```

Commit `server-cert.pem` so everyone has it. The private key in `certs/` never leaves the laptop. Create each person's account there with `python server.py adduser <name>`.

On every other machine, from the repo folder:

```bash
STORE_URL=https://<tailscale-ip>:8443 STORE_CERT=server-cert.pem python client.py
```

Use the IP on the server certificate. The CLI requires an HTTPS URL and verifies the server against `STORE_CERT`.

The server is only reachable while that laptop is on and running it.

## Files

| File | What it is |
| --- | --- |
| `server.py` | Flask app served over HTTPS on 127.0.0.1:8443 |
| `client.py` | CLI shell; trusts only `certs/cert.pem` |
| `make_cert.py` | Creates the self-signed certificate for localhost |
| `crypto.py` | From the course skeleton: key derivation, AES-GCM, key wrapping |
| `utils.py` | From the course skeleton: base64 JSON helpers |
| `objects.py` | From the course skeleton: object IDs and paths |
