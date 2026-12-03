# Secure object store - client.py
# Run: python client.py   (the server must be running)

import cmd
import os

import requests

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SERVER_URL = "https://127.0.0.1:8443"
# Trust only our own server certificate (created by make_cert.py).
CERT_FILE = os.path.join(BASE_DIR, "certs", "cert.pem")


class Client(cmd.Cmd):
    intro = "Secure Object Store CLI. Type help to list commands."
    prompt = "store> "

    def __init__(self):
        super().__init__()
        # Cookies live only in this session object, in memory.
        self.http = requests.Session()
        self.http.verify = CERT_FILE

    def do_ping(self, arg):
        """ping: check that the server is reachable over HTTPS."""
        try:
            r = self.http.get(SERVER_URL + "/", timeout=5)
            print(f"server replied {r.status_code}")
        except requests.exceptions.SSLError:
            print("refused: server certificate is not trusted")
        except requests.exceptions.ConnectionError:
            print(f"cannot reach server at {SERVER_URL}")

    def do_quit(self, arg):
        """quit: exit the CLI."""
        return True


if __name__ == "__main__":
    Client().cmdloop()
