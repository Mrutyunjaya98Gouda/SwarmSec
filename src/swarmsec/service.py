"""What the registrar and the node have in common as services: logs and limits on requests."""

import json
import logging
import os
import tempfile
import time
from datetime import UTC, datetime

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)

_STANDARD_FIELDS = set(vars(logging.makeLogRecord({}))) | {"message", "asctime", "color_message"}


class JsonFormatter(logging.Formatter):
    """One JSON object in each line. A peer's text can't start a line of its own."""

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
            **{k: v for k, v in vars(record).items() if k not in _STANDARD_FIELDS},
        }
        if record.exc_info:
            entry["error"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


def configure_logging() -> None:
    """Log in JSON to the standard error output, together with the web server.

    SWARMSEC_LOG_LEVEL sets the level. SWARMSEC_LOG_FORMAT=text is easier to read by eye.
    """
    handler = logging.StreamHandler()
    if os.environ.get("SWARMSEC_LOG_FORMAT", "").strip().lower() == "text":
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)r"))
    else:
        handler.setFormatter(JsonFormatter())
    level = os.environ.get("SWARMSEC_LOG_LEVEL", "").strip().upper()
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level if level in logging.getLevelNamesMapping() else logging.INFO)
    for name in ("uvicorn", "uvicorn.access", "uvicorn.error"):
        server = logging.getLogger(name)
        server.handlers = []
        server.propagate = True
    logging.getLogger("httpx").setLevel(logging.WARNING)  # it logs every request


class DiskCheck:
    """Tells whether a directory still takes data. Asks the disk at most every ten seconds,
    because anybody may call the health check."""

    def __init__(self, directory: str | os.PathLike):
        self._directory = directory
        self._checked = 0.0
        self._ok = False

    def ok(self) -> bool:
        now = time.monotonic()
        if not self._checked or now - self._checked > 10:
            self._checked = now
            try:
                with tempfile.TemporaryFile(dir=self._directory) as f:
                    f.write(bytes(4096))
                    f.flush()
                    os.fsync(f.fileno())
                self._ok = True
            except OSError as e:
                logger.error("Can't write to %s: %s", self._directory, e)
                self._ok = False
        return self._ok


class LimitRequestSize:
    """Refuses request bodies over the limit before they are kept in memory."""

    def __init__(self, app, limit: int):
        self.app = app
        self.limit = limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        body = b""
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > self.limit:
                answer = json.dumps({"detail": "The request is too large."}).encode()
                await send({
                    "type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"connection", b"close")],
                })
                await send({"type": "http.response.body", "body": answer})
                return

        delivered = False

        async def replay():
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)


async def refuse_invalid_request(_: Request, error: RequestValidationError) -> JSONResponse:
    """Say what is wrong without the input. It may be a secret, or text that JSON can't hold."""
    problems = [{"type": e["type"], "loc": [str(part) for part in e["loc"]], "msg": e["msg"]} for e in error.errors()]
    return JSONResponse({"detail": problems}, status_code=422)
