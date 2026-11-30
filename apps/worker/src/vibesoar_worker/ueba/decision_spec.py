"""KNOTS Simple UEBA's decision point ``ueba_user_risk`` (SM-010, ADR 0016).

Imported by ``vibesoar_worker.flows.decisions.spec_for`` in every process (the worker and
the scenario child), so it imports only the light rule modules.

- **Default (S4):** :func:`ueba_default`, the Python rules of ``rules.py`` on the
  decision context. KNOTS decides with it when no flow of the point is in PROD or the
  flow's run fails, and the score says so ("Scored by the KNOTS default").
- **Catalog:** the five factor names and their message keys ``ueba.factor.<name>``
  plus ``ueba.factor.unavailable`` (the web catalog ``apps/web/src/ueba/messages.ts`` has
  a text for each). A flow can neither add a factor nor write free text.
- **TEST pipeline:** synthetic users only (``user:synthetic-ueba-*``).
"""

from typing import Final

from pydantic import JsonValue, ValidationError

from vibesoar_contracts.decisions import DecisionInput, ScoreRecord
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_worker.flows.decisions import DecisionSpec, register
from vibesoar_worker.ueba.context import UebaContext
from vibesoar_worker.ueba.rules import FACTOR_ORDER, MESSAGE_PREFIX, UNAVAILABLE_KEY, default_record

POINT: Final = DecisionPoint.UEBA_USER_RISK
FACTOR_NAMES: Final = frozenset(f.value for f in FACTOR_ORDER)
MESSAGE_KEYS: Final = frozenset(
    {*(f"{MESSAGE_PREFIX}.{name}" for name in FACTOR_NAMES), UNAVAILABLE_KEY}
)


def ueba_default(item: DecisionInput) -> ScoreRecord | None:
    """The KNOTS default's score; ``None`` (the decision fails, the old score stays) when
    the context is not a UEBA context."""
    try:
        context = UebaContext.model_validate(item.context)
    except ValidationError:
        return None
    return default_record(item.subject, context)


def _synthetic(**values: JsonValue) -> dict[str, JsonValue]:
    base: dict[str, JsonValue] = {
        "today": "2026-10-27",
        "windowDays": 30,
        "office": "Synthetic Office",
        "peerGroup": {"id": "synthetic-office", "label": "Synthetic, Office", "size": 3},
        "sources": {"signIns": True, "fileActivity": True, "hr": True, "endpoint": True},
        "peerSignInDays": [[], []],
    }
    base.update(values)
    return base


SYNTHETIC_INPUTS: Final[tuple[tuple[str, dict[str, JsonValue]], ...]] = (
    ("user:synthetic-ueba-quiet", _synthetic()),
    (
        "user:synthetic-ueba-victim",
        _synthetic(
            malwareAlerts=[{"day": "2026-10-27", "device": "SYNTH-PC-01", "threat": "Synthetic"}]
        ),
    ),
    (
        "user:synthetic-ueba-busy",
        _synthetic(
            signInDays=[
                {"day": f"2026-10-{d}", "weekday": (d - 19) % 7, "first": "21:10", "last": "23:40"}
                for d in (19, 20, 21)
            ],
            fileActivity=[{"day": "2026-10-2" + str(d), "filesRead": 4000} for d in (1, 2, 3)],
        ),
    ),
)

register(
    DecisionSpec(
        point=POINT,
        default=ueba_default,
        message_keys=MESSAGE_KEYS,
        factor_names=FACTOR_NAMES,
        synthetic_inputs=SYNTHETIC_INPUTS,
    )
)
