"""``ErrorResponse`` answers sent directly from ASGI middleware."""

from pydantic import JsonValue
from starlette.types import Send

from vibesoar_contracts.common import ErrorResponse
from vibesoar_contracts.enums import ErrorCode


async def error_asgi(
    send: Send,
    status: int,
    code: ErrorCode,
    message: str,
    details: dict[str, JsonValue],
    extra_headers: dict[str, str] | None = None,
) -> None:
    body = (
        ErrorResponse(code=code, message=message, details=details)
        .model_dump_json(by_alias=True)
        .encode()
    )
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode()),
    ]
    headers += [(k.lower().encode(), v.encode()) for k, v in (extra_headers or {}).items()]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})
