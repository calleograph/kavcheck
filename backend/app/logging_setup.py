"""Структурированные журналы: JSON, request_id, маскирование секретов (пароли, токены, строки подключения)."""
from __future__ import annotations

import contextvars
import json
import logging
import re
import sys
from datetime import datetime, timezone

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")

_SENSITIVE_KEYS = re.compile(r"(pass(word)?|secret|token|authorization|cookie|api[_-]?key|license[_-]?key|bind)", re.I)
_SENSITIVE_IN_TEXT = re.compile(r"(?i)\b(password|passwd|pwd|secret|token|authorization|license[_-]?key)\b(\s*[=:]\s*)(\"[^\"\n]*\"|'[^'\n]*'|[^\s,;&\"']+)")
_STANDARD_ATTRS = set(logging.LogRecord("x", 0, "x", 0, "", (), None).__dict__) | {"message", "asctime", "taskName"}


def scrub(value):
    """Рекурсивно маскирует значения по «чувствительным» ключам и шаблонам в тексте."""
    if isinstance(value, dict):
        return {k: ("***" if isinstance(k, str) and _SENSITIVE_KEYS.search(k) else scrub(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(v) for v in value]
    if isinstance(value, str):
        return _SENSITIVE_IN_TEXT.sub(lambda m: f"{m.group(1)}{m.group(2)}***", value)
    return value


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            text = record.getMessage()                      # вместе с аргументами: секрет может прийти подстановкой %s
        except Exception:  # noqa: BLE001 — неверный формат сообщения покажет обработчик
            text = record.msg
        if isinstance(text, str) and (clean := scrub(text)) != text:
            record.msg, record.args = clean, ()
        for key in list(record.__dict__):
            if key not in _STANDARD_ATTRS and _SENSITIVE_KEYS.search(key):
                record.__dict__[key] = "***"
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {"ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(timespec="milliseconds"), "level": record.levelname,
                   "logger": record.name, "msg": record.getMessage(), "request_id": request_id_var.get()}
        for key, val in record.__dict__.items():
            if key not in _STANDARD_ATTRS and not key.startswith("_"):
                payload[key] = scrub(val)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


class ConsoleFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        base = f"{self.formatTime(record, '%H:%M:%S')} {record.levelname:<7} [{request_id_var.get()}] {record.name}: {record.getMessage()}"
        return base + ("\n" + self.formatException(record.exc_info) if record.exc_info else "")


def configure_logging(level: str = "INFO", fmt: str = "json") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter() if fmt == "json" else ConsoleFormatter())
    handler.addFilter(RedactingFilter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    for noisy in ("uvicorn.access", "ldap3", "smbprotocol", "smbclient", "spnego", "httpx", "httpcore"):  # журналы библиотек могут содержать подписанные ссылки и заголовки
        logging.getLogger(noisy).setLevel(logging.WARNING)
    for name in ("uvicorn", "uvicorn.error"):
        logging.getLogger(name).handlers.clear()
        logging.getLogger(name).propagate = True
