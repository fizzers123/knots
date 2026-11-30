"""What "a filled context section" means for the stories (LV-011 tests, LV-020 reset)."""

from collections.abc import Mapping

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ContextSectionKind


def _items(data: Mapping[str, JsonValue], key: str) -> list[JsonValue]:
    value = data.get(key)
    return value if isinstance(value, list) else []


def has_data(kind: ContextSectionKind, data: Mapping[str, JsonValue]) -> bool:
    """Whether a section shows something for the analyst (not only "not found")."""
    match kind:
        case ContextSectionKind.ENDPOINT:
            return bool(_items(data, "devices"))
        case ContextSectionKind.NETWORK:
            return bool(_items(data, "nac") or _items(data, "paths"))
        case ContextSectionKind.EMAIL:
            return bool(_items(data, "messages"))
        case ContextSectionKind.SANDBOX:
            return bool(_items(data, "reports"))
        case ContextSectionKind.IDENTITY_RISK | ContextSectionKind.ACCESS:
            return bool(_items(data, "users"))
        case ContextSectionKind.VULNERABILITIES:
            return any(
                isinstance(device, dict) and bool(_items(device, "findings"))
                for device in _items(data, "devices")
            )
