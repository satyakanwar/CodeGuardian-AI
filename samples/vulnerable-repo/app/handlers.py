"""HTTP handlers."""
import pickle
import subprocess

import requests
import yaml
from flask import Flask, redirect, request

from app.db import find_user

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    # VULN: command injection
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/calc")
def calc():
    expr = request.args.get("expr")
    return str(eval(expr))  # VULN: code injection


@app.route("/import", methods=["POST"])
def import_settings():
    settings = yaml.load(request.data)  # VULN: unsafe deserialisation
    return {"keys": list(settings)}


@app.route("/session", methods=["POST"])
def restore_session():
    return pickle.loads(request.data)  # VULN: insecure deserialisation


@app.route("/next")
def go_next():
    target = request.args.get("url")
    return redirect(target)  # VULN: open redirect


@app.route("/cart")
def add_to_cart():
    qty = int(request.args.get("qty"))
    return reserve_stock(qty)  # VULN: no range validation


def reserve_stock(qty):
    return {"reserved": qty}


@app.route("/user")
def user():
    return {"user": find_user(request.args.get("name"))}


def fetch_partner_feed():
    return requests.get("https://partner.example.com/feed", verify=False).json()  # VULN: TLS disabled


if __name__ == "__main__":
    app.run(debug=True)
