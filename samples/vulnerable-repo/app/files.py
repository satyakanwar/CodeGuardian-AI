"""File upload / download helpers."""
import os
import tempfile

from flask import request, send_file

UPLOAD_DIR = "/srv/uploads"


def download():
    filename = request.args.get("filename")
    # VULN: path traversal - user-controlled name joined without containment check
    return open(os.path.join(UPLOAD_DIR, filename), "rb").read()


def export_report(data):
    path = tempfile.mktemp(suffix=".csv")  # VULN: insecure temporary file
    with open(path, "w") as fh:
        fh.write(data)
    return send_file(path)
