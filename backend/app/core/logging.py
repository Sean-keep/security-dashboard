"""Structured logging (JSON lines) with request-id context.

One JSON object per line: ``ts`` (Asia/Shanghai), ``level``, ``logger``,
``message``, plus ``request_id`` when inside an HTTP request and any
``extra={...}`` fields the caller attached (rule_id, duration_ms, ...).
Callers must never put secrets (tokens, passwords, bot tokens) into log
records — log the outcome classification and duration instead.

``setup_logging()`` is idempotent and only configures the root handler the
first time, so importing this module from the scheduler process and the web
process behaves the same.
"""
from __future__ import annotations

import contextvars
import json
import logging
import sys
import time
import uuid
from datetime import datetime

from app.utils.timezone import LOCAL_TZ

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar(
    "request_id", default=""
)

# Fields LogRecord always carries; anything else in __dict__ came from
# extra={...} and belongs in the JSON payload.
_STANDARD_FIELDS = frozenset(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {
    "message",
    "asctime",
    "taskName",
}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.fromtimestamp(record.created, tz=LOCAL_TZ).isoformat(
                timespec="milliseconds"
            ),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        rid = getattr(record, "request_id", "") or request_id_var.get()
        if rid:
            payload["request_id"] = rid
        for key, value in record.__dict__.items():
            if key not in _STANDARD_FIELDS and key not in payload:
                try:
                    json.dumps(value)
                    payload[key] = value
                except (TypeError, ValueError):
                    payload[key] = str(value)
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


class _RequestIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if not getattr(record, "request_id", ""):
            record.request_id = request_id_var.get()
        return True


_configured = False


def setup_logging(level: int = logging.INFO) -> None:
    global _configured
    if _configured:
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(_RequestIdFilter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)
    _configured = True


def get_logger(name: str) -> logging.Logger:
    setup_logging()
    return logging.getLogger(name)


def new_request_id() -> str:
    return uuid.uuid4().hex


class log_duration:
    """Context manager: log an external call's duration + outcome class.

    Usage::

        with log_duration(logger, "telegram.send", chat_id=chat_id):
            ok, err = send_telegram(...)
        # caller sets outcome via the yielded dict: ctx["outcome"]="ok"
    """

    def __init__(self, logger: logging.Logger, event: str, **fields):
        self.logger = logger
        self.event = event
        self.fields = fields
        self.outcome = "ok"
        self._started = 0.0

    def __enter__(self):
        self._started = time.monotonic()
        return self

    def __exit__(self, exc_type, exc, tb):
        duration_ms = int((time.monotonic() - self._started) * 1000)
        outcome = "error" if exc_type is not None else self.outcome
        level = logging.WARNING if outcome != "ok" else logging.INFO
        self.logger.log(
            level,
            "%s %s",
            self.event,
            outcome,
            extra={
                "event": self.event,
                "outcome": outcome,
                "duration_ms": duration_ms,
                **self.fields,
            },
        )
        return False
