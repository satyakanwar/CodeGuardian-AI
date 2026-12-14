"""HTTP handlers."""
import ast
import ipaddress
import json
import subprocess
from urllib.parse import urlparse

import requests
import yaml
from flask import Flask, abort, redirect, request

from app.db import find_user

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = str(ipaddress.ip_address(request.args.get("host", "")))
    return subprocess.run(["ping", "-c", "1", host], capture_output=True, check=False, timeout=5).stdout


@app.route("/calc")
def calc():
    return str(ast.literal_eval(request.args.get("expr", "0")))


@app.route("/import", methods=["POST"])
def import_settings():
    settings = yaml.safe_load(request.data)
    return {"keys": list(settings)}


@app.route("/session", methods=["POST"])
def restore_session():
    return json.loads(request.data)


@app.route("/next")
def go_next():
    target = request.args.get("url", "/")
    if urlparse(target).netloc:
        abort(400)
    return redirect(target)


@app.route("/cart")
def add_to_cart():
    qty = int(request.args.get("qty", "1"))
    if not 1 <= qty <= 100:
        abort(400)
    return reserve_stock(qty)


def reserve_stock(qty):
    return {"reserved": qty}


@app.route("/user")
def user():
    return {"user": find_user(request.args.get("name", ""))}


def fetch_partner_feed():
    return requests.get("https://partner.example.com/feed", timeout=10).json()


if __name__ == "__main__":
    app.run()
