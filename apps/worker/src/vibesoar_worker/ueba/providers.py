"""What the UEBA ``detect`` step provider asks a run to do (FT-022).

The provider is a ``ProviderId`` of the ``connectors`` domain (``config/connectors/
providers.yaml``; before the domain's first activation the ``step_providers`` row):

| Provider | KNOTS Simple UEBA | An external product |
|---|---|---|
| ``builtin`` (the default) | scores (``attributes.ueba``) | nothing reads its data |
| ``exabeam`` (alert risk) | does not run | its alert risk (``uebaExternal.exabeam``) |
| ``builtin+exabeam`` | scores | its alert risk, next to the built-in score, never blended |
| another connector id | does not run | overlay: the product's per-user score (``overlay.py``) |

An **alert-risk product** scores alerts, not users (Exabeam's public API has no per-user
score, FT-021): KNOTS imports its alerts' risk from Gold (``external.py``). A combined
provider names ``builtin`` and one alert-risk product; the ``connectors`` domain allows
the combination for UEBA's ``detect`` step only, and the connector must have an enabled
instance (CON4). A combination with any other product is not run for that product: the
built-in score is, and the product goes into ``degraded``.
"""

from dataclasses import dataclass
from typing import Final

BUILTIN: Final = "builtin"
COMBINED: Final = "+"
"""``builtin+<product>``: both sources, side by side."""
ALERT_RISK_PRODUCTS: Final = frozenset({"exabeam"})
"""Products whose alerts reach UEBA's Gold ``external_risk`` (FT-021)."""


@dataclass(frozen=True)
class ProviderChoice:
    provider: str
    builtin: bool = False
    """KNOTS Simple UEBA scores."""
    alert_risk: tuple[str, ...] = ()
    """Products whose alert risk is imported from Gold."""
    overlay: str | None = None
    """A product whose per-user score replaces the built-in one (overlay mode)."""
    unsupported: tuple[str, ...] = ()
    """Products of a combination this worker cannot import: degraded, never called."""


def choice_of(provider: str) -> ProviderChoice:
    if provider == BUILTIN:
        return ProviderChoice(provider, builtin=True)
    if COMBINED not in provider:
        if provider in ALERT_RISK_PRODUCTS:
            return ProviderChoice(provider, alert_risk=(provider,))
        return ProviderChoice(provider, overlay=provider)
    parts = provider.split(COMBINED)
    products = tuple(dict.fromkeys(p for p in parts if p != BUILTIN))
    return ProviderChoice(
        provider,
        builtin=BUILTIN in parts,
        alert_risk=tuple(p for p in products if p in ALERT_RISK_PRODUCTS),
        unsupported=tuple(p for p in products if p not in ALERT_RISK_PRODUCTS),
    )
