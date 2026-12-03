import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from unittest.mock import patch

from werkzeug.serving import make_server

import make_cert
from auth import add_user
from client import Client
from server import create_app


class ObjectStoreTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.cert = self.root / "cert.pem"
        key = self.root / "key.pem"
        with patch.multiple(make_cert, CERT_DIR=self.root, CERT_FILE=self.cert, KEY_FILE=key):
            with redirect_stdout(io.StringIO()):
                make_cert.main()

        self.app = create_app(self.root / "server")
        with self.app.app_context():
            add_user("alice", "alice test password")
            add_user("bob", "bob test password")
        server = make_server("127.0.0.1", 0, self.app, ssl_context=(str(self.cert), str(key)))
        self.url = f"https://127.0.0.1:{server.server_port}"
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)

    def client(self, username):
        client = Client(self.url, self.cert, self.root / f"{username}.sqlite3")
        self.addCleanup(client.http.close)
        client.login(username, f"{username} test password")
        return client

    def upload(self, client, source):
        with redirect_stdout(io.StringIO()) as output:
            client.do_upload(f'"{source}"')
        return output.getvalue().split()[0]

    def test_encrypted_workflow_with_expiring_sharing(self):
        with patch.dict("os.environ", {"REQUESTS_CA_BUNDLE": str(self.root / "unrelated.pem")}):
            alice, bob = self.client("alice"), self.client("bob")
        source = self.root / "private-name.txt"
        source.write_bytes(b"first private contents")
        object_id = self.upload(alice, source)
        path = f"/objects/{object_id}"
        first = alice.request("GET", path)
        self.assertEqual(bob.request("GET", "/objects")["objects"], [])
        with self.assertRaisesRegex(ValueError, "Object not found"):
            bob.request("GET", path)
        with self.assertRaisesRegex(ValueError, "already exists"):
            alice.request("POST", "/objects", {
                "id": object_id, "wrapped_key": first["wrapped_key"], "blob": first["blob"],
            })

        stored, = self.app.config["BLOB_DIR"].iterdir()
        self.assertNotIn(source.name.encode(), stored.read_bytes())
        self.assertNotIn(source.read_bytes(), stored.read_bytes())
        target = self.root / "download"
        with redirect_stdout(io.StringIO()):
            alice.do_download(f'{object_id} "{target}"')
            alice.do_share(f"{object_id} bob 5")
        self.assertEqual(target.read_bytes(), source.read_bytes())
        self.assertEqual(bob.request("GET", "/objects")["objects"], [object_id])
        self.assertEqual(bob.verified_object(object_id)[0], source.read_bytes())
        grant = bob.request("GET", path)["grant"]
        with self.assertRaisesRegex(ValueError, "grant signature"):
            alice.request("PUT", path + "/share", {**grant, "expires_at": grant["expires_at"] + 60})
        for method in ("PUT", "DELETE"):
            with self.assertRaisesRegex(ValueError, "Object not found"):
                bob.request(method, path, {"expected_version": 1})

        source.write_bytes(b"updated private contents")
        with patch("object_api.Objects.new_id", return_value=stored.name):
            with self.assertRaisesRegex(ValueError, "could not be written"):
                alice.do_replace(f'{object_id} "{source}"')
        self.assertEqual(alice.request("GET", path), first)
        with redirect_stdout(io.StringIO()):
            alice.do_replace(f'{object_id} "{source}"')
        second = alice.request("GET", path)
        self.assertNotEqual(first["blob"][:12], second["blob"][:12])
        self.assertEqual(first["wrapped_key"], second["wrapped_key"])
        self.assertEqual(bob.verified_object(object_id)[0], source.read_bytes())
        for method in ("PUT", "DELETE"):
            with self.assertRaisesRegex(ValueError, "version has changed"):
                alice.request(method, path, {"expected_version": 1})

        with patch("object_api.time", SimpleNamespace(time=lambda: grant["expires_at"])):
            self.assertEqual(bob.request("GET", "/objects")["objects"], [])
            with self.assertRaisesRegex(ValueError, "Object not found"):
                bob.request("GET", path)

        with redirect_stdout(io.StringIO()):
            alice.do_delete(f"{object_id} 2")
        self.assertEqual(alice.request("GET", "/objects")["objects"], [])
        self.assertEqual(list(self.app.config["BLOB_DIR"].iterdir()), [])

    def test_download_rejects_tampering_substitution_and_rollback(self):
        alice = self.client("alice")
        source = self.root / "empty.txt"
        source.write_bytes(b"")
        object_id = self.upload(alice, source)
        path = f"/objects/{object_id}"
        first = alice.request("GET", path)
        with redirect_stdout(io.StringIO()):
            alice.do_replace(f'{object_id} "{source}"')
        second = alice.request("GET", path)
        different_id = self.upload(alice, source)
        different = alice.request("GET", f"/objects/{different_id}")

        restarted = self.client("alice")
        self.assertEqual(restarted.verified_object(object_id)[:1], (b"",))
        actual_request = restarted.request
        cases = [
            ({**second, "blob": bytes([second["blob"][0] ^ 1]) + second["blob"][1:]}, "failed verification"),
            ({**second, "blob": different["blob"]}, "failed verification"),
            (first, "rollback detected"),
        ]
        for reply, error in cases:
            with self.subTest(error=error):
                def request(method, route, fields=None):
                    return reply if route == path else actual_request(method, route, fields)

                with patch.object(restarted, "request", side_effect=request):
                    with self.assertRaisesRegex(ValueError, error):
                        restarted.verified_object(object_id)

        self.assertEqual(restarted.verified_object(object_id)[0], b"")
        for blob in self.app.config["BLOB_DIR"].iterdir():
            if blob.read_bytes() == second["blob"]:
                blob.unlink()
                break
        with self.assertRaisesRegex(ValueError, "Object data is missing"):
            restarted.request("GET", path)


if __name__ == "__main__":
    unittest.main()
