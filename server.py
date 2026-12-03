# Secure object store - server.py
# Run: python server.py   (run `python make_cert.py` once first)

import argparse
from getpass import getpass
from pathlib import Path

from flask import Flask, jsonify
from werkzeug.exceptions import HTTPException

from auth import add_user, auth
from database import init_database
from object_api import object_api

BASE_DIR = Path(__file__).resolve().parent
CERT_FILE = BASE_DIR / "certs" / "cert.pem"
KEY_FILE = BASE_DIR / "certs" / "key.pem"
HOST = "127.0.0.1"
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
    app = Flask(__name__)
    init_database(app, data_dir)
    app.register_blueprint(auth)
    app.register_blueprint(object_api)
    app.add_url_rule("/", view_func=index)
    app.register_error_handler(HTTPException, http_error)
    return app


app = create_app()


def main():
    parser = argparse.ArgumentParser(description="Run the HTTPS object store.")
    commands = parser.add_subparsers(dest="command")
    create_account = commands.add_parser("add-user", help="Provision a local account.")
    create_account.add_argument("username")
    args = parser.parse_args()
    if args.command == "add-user":
        with app.app_context():
            try:
                add_user(args.username, getpass("Password: "))
            except ValueError as error:
                raise SystemExit(str(error)) from None
        print(f"Created account {args.username}.")
        return

    if not (CERT_FILE.exists() and KEY_FILE.exists()):
        raise SystemExit("No certificate found. Run: python make_cert.py")
    app.run(host=HOST, port=PORT, ssl_context=(str(CERT_FILE), str(KEY_FILE)))


if __name__ == "__main__":
    main()
