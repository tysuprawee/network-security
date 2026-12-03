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

Create accounts locally before starting the server.

```bash
python server.py add-user alice
python server.py add-user bob
```

Start the server, then the CLI in a second terminal:

```bash
python server.py
```

```bash
python client.py
```

In the CLI, `ping` checks the HTTPS connection and `quit` exits.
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
The CLI keeps password-encrypted private keys and its version history in
`client-data/`. Keep that directory to continue using the same keys and version
history after restarting the CLI.

Run the HTTPS integration tests with `python -m unittest -v`.

## Files

| File | What it is |
| --- | --- |
| `server.py` | Flask app served over HTTPS on 127.0.0.1:8443 |
| `client.py` | CLI shell; trusts only `certs/cert.pem` |
| `make_cert.py` | Creates the self-signed certificate for localhost |
| `crypto.py` | From the course skeleton: key derivation, AES-GCM, key wrapping |
| `utils.py` | From the course skeleton: base64 JSON helpers |
| `objects.py` | From the course skeleton: object IDs and paths |
