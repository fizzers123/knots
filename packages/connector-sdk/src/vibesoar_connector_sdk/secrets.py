"""Secrets provider interface and the development implementation (NFR-08).

Connector credentials only ever come from a ``SecretsProvider``. The database stores a
reference (``secrets_ref``), never the value. Every value a provider hands out is
registered with its ``SecretRedactor``, which the runner and the action engine apply to
results, error messages and log fields, so a connector that echoes its token still
cannot leak it.
"""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol

from pydantic import JsonValue, SecretStr, TypeAdapter, ValidationError

from vibesoar_connector_sdk.errors import SecretNotFoundError

REDACTED = "[redacted]"
MIN_REDACTED_LENGTH = 4
"""Shorter values are not registered, so redaction does not mangle ordinary text."""

DEV_SECRETS_FILE = Path("secrets/dev-secrets.json")
"""Default location of the development file. ``secrets/`` is git-ignored."""

_DEV_FILE: TypeAdapter[dict[str, str]] = TypeAdapter(dict[str, str])


class SecretRedactor:
    """Replaces every registered secret value with ``[redacted]``."""

    def __init__(self) -> None:
        self._values: set[str] = set()

    def register(self, value: str) -> None:
        if len(value) >= MIN_REDACTED_LENGTH:
            self._values.add(value)

    def redact_text(self, text: str) -> str:
        """Longest first, so a secret that contains another one is removed completely."""
        for value in sorted(self._values, key=len, reverse=True):
            if value in text:
                text = text.replace(value, REDACTED)
        return text

    def redact_json(self, value: JsonValue) -> JsonValue:
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, list):
            return [self.redact_json(item) for item in value]
        if isinstance(value, dict):
            return {self.redact_text(k): self.redact_json(v) for k, v in value.items()}
        return value

    def redact_object(self, value: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
        return {self.redact_text(k): self.redact_json(v) for k, v in value.items()}


class SecretsProvider(Protocol):
    """Resolves a reference such as ``defender/client-secret`` to its value."""

    @property
    def redactor(self) -> SecretRedactor: ...

    async def get(self, reference: str) -> SecretStr:
        """Return the secret or raise ``SecretNotFoundError`` (which names the reference only)."""
        ...


class DevFileSecretsProvider:
    """Reads ``{"reference": "value", ...}`` from a git-ignored JSON file, for development.

    The file is read on every lookup, so a rotated secret is picked up without restart.
    Production deployments use a vault-backed provider with the same interface.
    """

    def __init__(
        self, path: Path = DEV_SECRETS_FILE, redactor: SecretRedactor | None = None
    ) -> None:
        self._path = path
        self._redactor = redactor if redactor is not None else SecretRedactor()

    def __repr__(self) -> str:
        return f"DevFileSecretsProvider(path={str(self._path)!r})"

    @property
    def redactor(self) -> SecretRedactor:
        return self._redactor

    def _load(self) -> dict[str, str]:
        """The error never echoes the file content: it is full of secrets."""
        try:
            raw = self._path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        try:
            return _DEV_FILE.validate_python(json.loads(raw))
        except (json.JSONDecodeError, ValidationError):
            msg = f"{self._path} must be a JSON object of string values"
            raise ValueError(msg) from None

    async def get(self, reference: str) -> SecretStr:
        values = self._load()
        if reference not in values:
            msg = f"secret reference {reference!r} not found"
            raise SecretNotFoundError(msg)
        value = values[reference]
        self._redactor.register(value)
        return SecretStr(value)
