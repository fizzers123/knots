"""Opaque keyset cursors for signal lists (newest first: ``receivedAt`` desc, ``id`` desc)."""

import base64
import binascii
from dataclasses import dataclass
from datetime import datetime

from pydantic import AwareDatetime, BaseModel, ConfigDict, ValidationError

from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.ids import Uuid


@dataclass(frozen=True)
class Position:
    received_at: datetime
    signal_id: str


class _Cursor(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    r: AwareDatetime
    i: Uuid


def encode_cursor(position: Position) -> str:
    raw = _Cursor(r=position.received_at, i=position.signal_id).model_dump_json()
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def decode_cursor(cursor: str | None) -> Position | None:
    """``None`` for the first page. A cursor that was not issued here answers 422."""
    if cursor is None:
        return None
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        parsed = _Cursor.model_validate_json(base64.urlsafe_b64decode(padded.encode()))
    except (ValueError, binascii.Error, ValidationError):
        raise ApiError(
            422, ErrorCode.VALIDATION_FAILED, "Invalid cursor", {"field": "cursor"}
        ) from None
    return Position(received_at=parsed.r, signal_id=parsed.i)
