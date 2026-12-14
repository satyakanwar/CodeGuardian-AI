"""File upload / download helpers with containment checks."""
import tempfile
from pathlib import Path

from flask import abort, request, send_file

UPLOAD_DIR = Path("/srv/uploads").resolve()


def download():
    requested = (UPLOAD_DIR / request.args.get("filename", "")).resolve()
    if not requested.is_relative_to(UPLOAD_DIR) or not requested.is_file():
        abort(404)
    return requested.read_bytes()


def export_report(data):
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as fh:
        fh.write(data)
    return send_file(fh.name)
