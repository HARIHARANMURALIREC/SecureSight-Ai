import json
import logging
import sys
from datetime import datetime, timezone


class JsonFormatter(logging.Formatter):
    SENSITIVE = {"password", "token", "jwt", "authorization", "api_key", "cookie", "secret"}

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra = getattr(record, "extra_data", None)
        if isinstance(extra, dict):
            payload.update(self._redact(extra))
        if record.exc_info:
            payload["exc_type"] = record.exc_info[0].__name__ if record.exc_info[0] else None
            payload["traceback"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)

    def _redact(self, data: dict) -> dict:
        cleaned = {}
        for key, value in data.items():
            if any(s in key.lower() for s in self.SENSITIVE):
                cleaned[key] = "[redacted]"
            else:
                cleaned[key] = value
        return cleaned


def setup_logging() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)


def log_event(logger: logging.Logger, message: str, **kwargs) -> None:
    logger.info(message, extra={"extra_data": kwargs})
