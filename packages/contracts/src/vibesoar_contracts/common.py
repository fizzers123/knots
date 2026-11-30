"""Error and pagination models used by every route."""

from pydantic import Field

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import ErrorCode


class ErrorResponse(ContractModel):
    """Every non-2xx response. ``details`` never contains secrets or CID (NFR-07, NFR-08)."""

    code: ErrorCode
    message: str = Field(min_length=1, max_length=1000)
    details: dict[str, JsonValue] = Field(default_factory=dict)


class Page[ItemT](ContractModel):
    """Cursor pagination. ``next_cursor`` is opaque and absent on the last page."""

    items: list[ItemT]
    next_cursor: str | None = None
    total: int | None = Field(default=None, ge=0)


class PageQuery(ContractModel):
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)
