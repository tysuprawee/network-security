# Secure object store - server.py
# Run: python server.py   (run `python make_cert.py` once first)

import os

from flask import Flask

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CERT_FILE = os.path.join(BASE_DIR, "certs", "cert.pem")
KEY_FILE = os.path.join(BASE_DIR, "certs", "key.pem")
HOST = "127.0.0.1"
PORT = 8443

app = Flask(__name__)

INDEX_HTML = """<!doctype html>
<html>
<head><meta charset="utf-8"><title>Secure Object Store</title></head>
<body>
<h1>Secure Object Store</h1>
<p>The server is running over HTTPS.</p>
</body>
</html>
"""


@app.get("/")
def index():
    return INDEX_HTML


if __name__ == "__main__":
    if not (os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE)):
        raise SystemExit("No certificate found. Run: python make_cert.py")
    app.run(host=HOST, port=PORT, ssl_context=(CERT_FILE, KEY_FILE))
