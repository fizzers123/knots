"""Keep CID and secrets out of the audit log (NFR-07, NFR-08).

Event payloads are written by many modules. Before a payload is chained, every key whose
name suggests free text or a credential is dropped, at any depth. The record keeps the
number and the paths of the dropped keys, so a reviewer sees that something was removed
without seeing what. Free text (markdown) can carry client identifying data, so every key
ending in ``Md`` goes too; the activity feed is where text lives.
"""

from dataclasses import dataclass, field

from pydantic import JsonValue

DENIED_EXACT = frozenset({"cid", "iban", "body", "text", "content", "rawtext"})
DENIED_SUFFIXES = ("md", "html")
DENIED_PARTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "credential",
    "authorization",
    "cookie",
    "privatekey",
    "private_key",
)
MAX_REPORTED = 20


def is_denied(key: str) -> bool:
    lowered = key.lower()
    return (
        lowered in DENIED_EXACT
        or lowered.endswith(DENIED_SUFFIXES)
        or any(part in lowered for part in DENIED_PARTS)
    )


@dataclass
class ScrubReport:
    dropped: list[str] = field(default_factory=list)

    def as_details(self) -> dict[str, JsonValue]:
        if not self.dropped:
            return {}
        paths: list[JsonValue] = list(self.dropped[:MAX_REPORTED])
        return {"droppedKeys": len(self.dropped), "droppedKeyPaths": paths}


def _scrub(value: JsonValue, path: str, report: ScrubReport) -> JsonValue:
    if isinstance(value, dict):
        kept: dict[str, JsonValue] = {}
        for key, item in value.items():
            child = f"{path}.{key}" if path else key
            if is_denied(key):
                report.dropped.append(child)
            else:
                kept[key] = _scrub(item, child, report)
        return kept
    if isinstance(value, list):
        return [_scrub(item, f"{path}[]", report) for item in value]
    return value


def scrub(payload: dict[str, JsonValue]) -> tuple[dict[str, JsonValue], ScrubReport]:
    report = ScrubReport()
    kept: dict[str, JsonValue] = {}
    for key, item in payload.items():
        if is_denied(key):
            report.dropped.append(key)
        else:
            kept[key] = _scrub(item, key, report)
    return kept, report
