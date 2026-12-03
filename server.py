import getpass
import os
import sys
from pathlib import Path

from flask import Flask, jsonify
from werkzeug.exceptions import HTTPException

from auth import add_user, auth
from database import init_database
from object_api import object_api

BASE_DIR = Path(__file__).resolve().parent
CERT_FILE = BASE_DIR / "certs" / "cert.pem"
KEY_FILE = BASE_DIR / "certs" / "key.pem"

HOST = os.environ.get("STORE_HOST", "127.0.0.1")
PORT = 8443

INDEX_HTML = """<!doctype html>
<html>
<head><meta charset="utf-8"><title>Secure Object Store</title></head>
<body>
<h1>Secure Object Store</h1>
<p>The server is running over HTTPS.</p>
</body>
</html>
"""


def index():
    return INDEX_HTML

def http_error(error):
    return jsonify(error=error.description), error.code


def create_app(data_dir=BASE_DIR / "server-data"):
    web_app = Flask(__name__)
    init_database(web_app, data_dir)
    web_app.register_blueprint(auth, url_prefix="/api")
    web_app.register_blueprint(object_api, url_prefix="/api")
    web_app.add_url_rule("/", view_func=index)
    web_app.register_error_handler(HTTPException, http_error)
    return web_app


app = create_app()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "adduser":
        username = sys.argv[2]
        with app.app_context():
            try:
                add_user(username, getpass.getpass(f"Password for {username}: "))
            except ValueError as error:
                raise SystemExit(str(error))
        print(f"Added user {username}")
    elif len(sys.argv) == 1:
        if not CERT_FILE.exists() or not KEY_FILE.exists():
            raise SystemExit("No certificate found. Run: python make_cert.py")
        cert_paths = (str(CERT_FILE), str(KEY_FILE))
        app.run(host=HOST, port=PORT, ssl_context=cert_paths)
    else:
        raise SystemExit("Usage: python server.py [adduser <username>]")
