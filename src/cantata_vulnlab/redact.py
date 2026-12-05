"""Secret wrapper and log redaction. Secrets never appear in repr/str/logs."""
from __future__ import annotations

import logging
import re
import threading

REDACTED = "[REDACTED]"
_lock = threading.Lock()
_registered: set[str] = set()
# NVD keys are UUIDs; also scrub generic key=value / header style leaks.
_PATTERNS = [
    re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),
    re.compile(r"(?i)(apikey|api_key|password|passwd|token|secret)(\s*[=:]\s*)\S+"),
]


def register_secret(value: str) -> None:
    if value:
        with _lock:
            _registered.add(value)


def scrub(text: str) -> str:
    with _lock:
        values = sorted(_registered, key=len, reverse=True)
    for v in values:
        text = text.replace(v, REDACTED)
    text = _PATTERNS[0].sub(REDACTED, text)
    text = _PATTERNS[1].sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    return text


class Secret:
    """Holds a secret; repr/str/format never reveal it. Use .reveal() at the point of use only."""

    __slots__ = ("_v",)

    def __init__(self, value: str):
        self._v = value
        register_secret(value)

    def reveal(self) -> str:
        return self._v

    def __repr__(self) -> str:
        return f"Secret({REDACTED})"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return REDACTED

    def __bool__(self) -> bool:
        return bool(self._v)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and self._v == other._v

    __hash__ = None  # type: ignore[assignment]

    def __reduce__(self):
        raise TypeError("Secret cannot be pickled")


_factory_installed = False


def install_log_redaction(logger: logging.Logger | None = None) -> None:
    """Scrub every log record process-wide (record factory), so child loggers and any handler are covered.

    Logger-level filters do not apply to child loggers, so a record factory is used instead.
    """
    global _factory_installed
    if _factory_installed:
        return
    old = logging.getLogRecordFactory()

    def factory(*args, **kwargs):
        record = old(*args, **kwargs)
        try:
            record.msg = scrub(record.getMessage())
        except Exception:
            record.msg = scrub(str(record.msg))
        record.args = ()
        return record

    logging.setLogRecordFactory(factory)
    _factory_installed = True
