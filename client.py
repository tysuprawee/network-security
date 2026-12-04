import cmd
import os
import shlex
import time
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path
from urllib.parse import urlsplit

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from client_state import ClientState
from crypto import decrypt_verify, sign_encrypt, sign_grant, unwrap_cek, verify_grant, wrap_cek
from objects import Objects, valid_version
from utils import deserialize_command, serialize_command

BASE_DIR = Path(__file__).resolve().parent
SERVER_URL = os.environ.get("STORE_URL", "https://127.0.0.1:8443")
CERT_FILE = os.environ.get("STORE_CERT", BASE_DIR / "certs" / "cert.pem")
STATE_FILE = BASE_DIR / "client-data" / "state.sqlite3"


class Client(cmd.Cmd):
    intro = "Secure Object Store CLI. Type help to list commands."
    prompt = "store> "

    def __init__(self, server_url=SERVER_URL, cert_file=CERT_FILE, state_file=STATE_FILE):
        # No tab completion, so cmd never imports readline (it crashes on some Windows setups).
        super().__init__(completekey=None)
        url = urlsplit(server_url)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.query
            or url.fragment
        ):
            raise ValueError("STORE_URL must be an HTTPS server URL without credentials, a query, or a fragment.")
        cert_path = str(cert_file)
        if not cert_path.strip():
            raise ValueError("STORE_CERT must point to the server certificate.")
        self.server_url = url.geturl().rstrip("/")
        self.http = requests.Session()
        self.http.verify = cert_path
        self.state = ClientState(state_file)
        self.username = None
        self.signing_key = None
        self.wrapping_key = None

    def onecmd(self, line):
        try:
            return super().onecmd(line)
        except requests.exceptions.SSLError:
            print("Refused: server certificate is not trusted.")
        except requests.RequestException as error:
            print(f"Request failed: {error}")
        except (ValueError, OSError) as error:
            print(error)

    def emptyline(self):
        # An empty line should never repeat a write.
        return None

    def request(self, method, path, fields=None):
        response = self.http.request(
            method, self.server_url + "/api" + path, timeout=15,
            allow_redirects=False,
            data=None if fields is None else serialize_command(fields),
            headers={"Content-Type": "application/json"},
            verify=self.http.verify,
        )
        if not 200 <= response.status_code < 300:
            try:
                reason = response.json().get("error")
            except (ValueError, AttributeError):
                reason = None
            raise ValueError(reason or f"Server returned HTTP {response.status_code}.")
        return deserialize_command(response.text)

    @staticmethod
    def arguments(arg, count, usage):
        lexer = shlex.shlex(arg, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        # Keep backslashes in Windows paths.
        lexer.escape = ""
        values = list(lexer)
        if len(values) != count:
            raise ValueError(f"Usage: {usage}")
        return values

    @staticmethod
    def object_path(object_id):
        if not Objects.is_valid_id(object_id):
            raise ValueError("Invalid object ID.")
        return f"/objects/{object_id}"

    def require_login(self):
        if self.username is None:
            raise ValueError("Log in first.")

    def login(self, username, password):
        if self.username is not None:
            raise ValueError("Log out before switching accounts.")
        self.request("POST", "/login", {"username": username, "password": password})
        try:
            signing, wrapping = self.state.keypair(username, password)
            public_keys = {
                "signing_key": signing.public_key().public_bytes_raw(),
                "wrapping_key": wrapping.public_key().public_bytes_raw(),
            }
            self.request("PUT", "/keys", public_keys)
        except Exception:
            self.http.cookies.clear()
            raise
        self.username = username
        self.signing_key, self.wrapping_key = signing, wrapping

    def do_login(self, arg):
        """login USERNAME: log in and unlock the local keys for this account."""
        username, = self.arguments(arg, 1, "login USERNAME")
        self.login(username, getpass("Password: "))
        print(f"Logged in as {username}.")

    def do_logout(self, arg):
        """logout: revoke the session and lock the local keys."""
        self.request("POST", "/logout")
        self.http.cookies.clear()
        self.username = None
        self.signing_key = None
        self.wrapping_key = None
        print("Logged out.")

    def do_whoami(self, arg):
        """whoami: show the logged-in account (needs a valid session)."""
        print(self.request("GET", "/whoami")["username"])

    def do_ping(self, arg):
        """ping: check that the server is reachable over HTTPS."""
        reply = self.http.get(self.server_url + "/", timeout=5,
                              allow_redirects=False, verify=self.http.verify)
        print(f"Server replied {reply.status_code}.")

    def encrypt_file(self, object_id, path, version, cek=None):
        path = Path(path)
        file_data = {
            "filename": path.name,
            "author": self.username,
            "modified_at": datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(),
            "uploaded_at": datetime.now(timezone.utc).isoformat(),
            "contents": path.read_bytes(),
        }
        payload = serialize_command(file_data).encode("utf-8")
        return sign_encrypt(bytes.fromhex(object_id), payload, self.signing_key, version=version, cek=cek)

    def do_upload(self, arg):
        """upload FILE: encrypt and store a new object."""
        self.require_login()
        path, = self.arguments(arg, 1, "upload FILE")

        object_id = Objects.new_id()
        blob, cek = self.encrypt_file(object_id, path, 1)
        wrapped_key, = wrap_cek(bytes.fromhex(object_id), cek, [self.wrapping_key.public_key()])
        self.request("POST", "/objects", {"id": object_id, "blob": blob, "wrapped_key": wrapped_key})
        self.state.remember_version(self.username, object_id, 1)
        print(f"{object_id} version 1")

    def do_list(self, arg):
        """list: show the object IDs you can read."""
        self.require_login()
        for object_id in self.request("GET", "/objects")["objects"]:
            print(object_id)

    def verified_object(self, object_id):
        self.require_login()
        record = self.request("GET", self.object_path(object_id))
        version = record.get("version")
        if record.get("id") != object_id or not valid_version(version):
            raise ValueError("Server returned an unexpected object or version.")
        owner = record["owner"]
        owner_keys = self.request("GET", f"/keys/{owner}")
        signing_key = ed25519.Ed25519PublicKey.from_public_bytes(owner_keys["signing_key"])
        if owner == self.username:
            wrapped_key = record.get("wrapped_key")
        else:
            grant = record.get("grant")
            if (
                not isinstance(grant, dict)
                or grant.get("id") != object_id
                or grant.get("recipient") != self.username
                or grant.get("permission") != "read"
                or type(grant.get("expires_at")) is not int
                or grant["expires_at"] <= int(time.time())
            ):
                raise ValueError("Sharing grant is invalid or expired.")
            try:
                verify_grant(grant, signing_key)
            except (InvalidSignature, ValueError):
                raise ValueError("Sharing grant failed verification.") from None
            wrapped_key = grant.get("wrapped_key")
        object_id_bytes = bytes.fromhex(object_id)
        cek, error = unwrap_cek(object_id_bytes, [wrapped_key], self.wrapping_key)
        if cek is None:
            raise ValueError(error)
        plaintext, error = decrypt_verify(
            object_id_bytes, record.get("blob"), cek, signing_key, version=version
        )
        if plaintext is None:
            raise ValueError(error)
        payload = deserialize_command(plaintext)
        contents = payload.get("contents")
        if not isinstance(contents, bytes):
            raise ValueError("Object payload has no file contents.")
        self.state.remember_version(self.username, object_id, version, reject_older=True)
        return contents, cek, version, owner

    def do_download(self, arg):
        """download OBJECT_ID FILE: verify an object and save it to a new file."""
        object_id, dest = self.arguments(arg, 2, "download OBJECT_ID FILE")
        contents, _, version, _ = self.verified_object(object_id)
        with Path(dest).open("xb") as output:
            output.write(contents)
        print(f"Saved {dest} (version {version}).")

    def do_replace(self, arg):
        """replace OBJECT_ID FILE: upload a new version of an object you own."""
        object_id, source = self.arguments(arg, 2, "replace OBJECT_ID FILE")
        _, cek, version, owner = self.verified_object(object_id)
        if owner != self.username:
            raise ValueError("Only the owner can replace this object.")
        next_version = version + 1
        blob, _ = self.encrypt_file(object_id, source, next_version, cek)
        self.request("PUT", self.object_path(object_id), {"expected_version": version, "blob": blob})
        self.state.remember_version(self.username, object_id, next_version)
        print(f"{object_id} version {next_version}")

    def do_delete(self, arg):
        """delete OBJECT_ID VERSION: delete an object you own at its expected version."""
        self.require_login()
        object_id, version = self.arguments(arg, 2, "delete OBJECT_ID VERSION")
        self.request("DELETE", self.object_path(object_id), {"expected_version": int(version)})
        print(f"Deleted {object_id}.")

    def do_share(self, arg):
        """share OBJECT_ID USERNAME MINUTES: give another account temporary read access."""
        object_id, recipient, minutes = self.arguments(arg, 3, "share OBJECT_ID USERNAME MINUTES")
        minutes = int(minutes)
        if minutes < 1:
            raise ValueError("Enter a positive number of minutes.")
        _, cek, _, owner = self.verified_object(object_id)
        if owner != self.username:
            raise ValueError("Only the owner can share this object.")
        keys = self.request("GET", f"/keys/{recipient}")
        recipient_key = x25519.X25519PublicKey.from_public_bytes(keys["wrapping_key"])
        wrapped_key, = wrap_cek(bytes.fromhex(object_id), cek, [recipient_key])
        grant = sign_grant({
            "id": object_id,
            "recipient": recipient,
            "permission": "read",
            "expires_at": int(time.time()) + minutes * 60,
            "wrapped_key": wrapped_key,
        }, self.signing_key)
        self.request("PUT", self.object_path(object_id) + "/share", grant)
        print(f"Shared {object_id} with {recipient} for {minutes} minutes.")

    def do_quit(self, arg):
        """quit: exit the CLI."""
        self.http.close()
        return True

    do_EOF = do_quit


if __name__ == "__main__":
    try:
        client = Client()
    except ValueError as error:
        raise SystemExit(str(error)) from None
    client.cmdloop()
