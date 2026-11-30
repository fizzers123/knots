"""The record error the SDK raises when a record breaks its schema. Standard library only,
so the sandbox can import it without the contracts (NB-036)."""

MAX_NAMED_FIELDS = 10


class RecordError(ValueError):
    """A record broke its schema. ``fields`` are schema paths, never values."""

    def __init__(self, kind: str, fields: tuple[str, ...]) -> None:
        named = ", ".join(fields) if fields else "(root)"
        super().__init__(f"{kind} record rejected: {named}")
        self.kind = kind
        self.fields = fields


__all__ = ["MAX_NAMED_FIELDS", "RecordError"]
