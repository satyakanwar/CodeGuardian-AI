"""Structured JSON logging with correlation IDs and secret masking."""
from __future__ import annotations

import contextvars
import json
import logging
import re
import sys
from datetime import UTC, datetime

correlation_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("correlation_id", default="-")
scan_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("scan_id", default="-")

# Patterns are deliberately broad: a false mask in a log line is cheap, a leaked secret is not.
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(authorization[\"']?\s*[:=]\s*[\"']?(?:bearer|token|basic)\s+)[A-Za-z0-9._~+/=-]+"), r"\1***"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 ***"),
    (re.compile(r"(?i)((?:api[_-]?key|secret|password|passwd|pwd|token|accountkey|sharedaccesskey)[\"']?\s*[:=]\s*[\"']?)[^\s\"';,]{4,}"), r"\1***"),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})\b"), "ghx_***"),
    (re.compile(r"\b(github_pat_[A-Za-z0-9_]{20,})\b"), "github_pat_***"),
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), r"\1****************"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "-----PRIVATE KEY REDACTED-----"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "jwt.***"),
    (re.compile(r"\b(sk_(?:live|test)_)[A-Za-z0-9]{10,}"), r"\1***"),
]


def mask_secrets(text: str) -> str:
    if not text:
        return text
    for pattern, repl in _SECRET_PATTERNS:
        text = pattern.sub(repl, text)
    return text


class JsonFormatter(logging.Formatter):
    def __init__(self, service: str):
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "service": self.service,
            "logger": record.name,
            "msg": mask_secrets(record.getMessage()),
            "correlation_id": correlation_id_var.get(),
            "scan_id": scan_id_var.get(),
        }
        extra = getattr(record, "extra_fields", None)
        if isinstance(extra, dict):
            payload.update({k: mask_secrets(str(v)) if isinstance(v, str) else v for k, v in extra.items()})
        if record.exc_info:
            payload["exc"] = mask_secrets(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def configure_logging(service: str, level: str = "INFO") -> None:
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(service))
    root.addHandler(handler)
    root.setLevel(level.upper())
    for noisy in ("httpx", "httpcore", "azure", "mcp", "uvicorn.access", "a2a", "sse_starlette"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def log_extra(**fields) -> dict:
    return {"extra_fields": fields}
