"""What the UEBA worker stores, computed by the worker itself (test data only).

The risk page must show what ``vibesoar_worker.ueba`` computed and nothing it did not:
these helpers run the worker's KNOTS default (``rules.default_record``) and its storage
mapping (``explain.to_scored``) over the shipped flow's scenario contexts, so the tests
compare the page with the worker's own numbers instead of numbers written by hand.
"""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from pydantic import JsonValue

from vibesoar_contracts.decisions import ScoreRecord
from vibesoar_worker.ueba.context import UebaContext
from vibesoar_worker.ueba.explain import to_scored
from vibesoar_worker.ueba.models import ScoredUser
from vibesoar_worker.ueba.rules import default_record

ROOT: Final = Path(__file__).resolve().parents[4]
PAYLOADS: Final = ROOT / "flows" / "simple-ueba" / "scenarios" / "payloads"
NAMES: Final = tuple(sorted(p.stem for p in PAYLOADS.glob("*.json")))
DEPARTING: Final = "departing-rm-u10227"
"""The demo user with the highest score (78 with HR, 62 without, SEC-INC-48198)."""
COMPUTED_AT: Final = datetime(2026, 10, 27, 8, 17, tzinfo=UTC)


def context(name: str) -> UebaContext:
    return UebaContext.model_validate(json.loads((PAYLOADS / f"{name}.json").read_text()))


def record(name: str, subject: str = "user:u10227") -> ScoreRecord:
    return default_record(subject, context(name))


def scored(name: str, user_id: str = "u10227", *, at: datetime = COMPUTED_AT) -> ScoredUser:
    return to_scored(user_id, record(name, f"user:{user_id}"), context(name), computed_at=at)


def attributes(name: str, user_id: str = "u10227") -> dict[str, JsonValue]:
    """``attributes.ueba`` and ``attributes.uebaHr`` exactly as ``store_score`` writes them."""
    result = scored(name, user_id)
    return {
        "ueba": result.public.model_dump(mode="json", by_alias=True),
        "uebaHr": result.restricted.model_dump(mode="json", by_alias=True),
    }


def days_ago(days: int) -> datetime:
    return COMPUTED_AT - timedelta(days=days)
