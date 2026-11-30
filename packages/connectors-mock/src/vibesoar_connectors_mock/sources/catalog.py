"""The signal sources of the demo bank (KN-013): ids, products, volumes and timing.

Volumes are items per weekday for Example Privatbank AG (about 1,800 in total on a
weekday, a third of that on a weekend), which is plausible for the SOC of a mid-sized
private bank. The portal is fed by staff reports (KN-015), never generated.
"""

from dataclasses import dataclass

from vibesoar_contracts.enums import Classification


@dataclass(frozen=True)
class SourceSpec:
    id: str
    """Connector id, also ``Signal.sourceId``."""
    product: str
    weekday_volume: int
    """Items on an average weekday. Zero: the source is never generated (portal)."""
    weekend_factor: float
    """Weekend volume relative to a weekday."""
    flatness: float
    """0: office rhythm only, 1: the same rate around the clock (network noise)."""
    delay_seconds: tuple[int, int]
    """How long the product takes to publish an item after it saw it (min, max)."""
    malformed_rate: float
    """Share of items the product publishes broken (truncated, wrong types)."""
    resend_rate: float
    """Share of items the product publishes a second time (a real duplicate)."""
    min_classification: Classification = Classification.INTERNAL
    """The lowest classification a signal of this source may carry (the intake raises
    lower values to this floor, so a normaliser or flow can never downgrade them)."""


SENTINEL = SourceSpec(
    id="sentinel",
    product="Microsoft Sentinel",
    weekday_volume=220,
    weekend_factor=0.4,
    flatness=0.3,
    delay_seconds=(60, 300),
    malformed_rate=0.001,
    resend_rate=0.008,
)
DEFENDER_XDR = SourceSpec(
    id="defender-xdr",
    product="Microsoft Defender XDR",
    weekday_volume=380,
    weekend_factor=0.35,
    flatness=0.2,
    delay_seconds=(20, 90),
    malformed_rate=0.001,
    resend_rate=0.003,
)
DEFENDER_OFFICE = SourceSpec(
    id="defender-office",
    product="Microsoft Defender for Office 365",
    weekday_volume=160,
    weekend_factor=0.3,
    flatness=0.1,
    delay_seconds=(30, 120),
    malformed_rate=0.001,
    resend_rate=0.0,
)
ENTRA_PROTECTION = SourceSpec(
    id="entra-id-protection",
    product="Microsoft Entra ID Protection",
    weekday_volume=120,
    weekend_factor=0.3,
    flatness=0.2,
    delay_seconds=(60, 600),
    malformed_rate=0.001,
    resend_rate=0.0,
)
FORTIANALYZER = SourceSpec(
    id="fortianalyzer",
    product="FortiAnalyzer",
    weekday_volume=700,
    weekend_factor=0.6,
    flatness=0.6,
    delay_seconds=(5, 30),
    malformed_rate=0.002,
    resend_rate=0.0,
)
DLP_GATEWAY = SourceSpec(
    id="dlp-gateway",
    product="DLP gateway",
    weekday_volume=140,
    weekend_factor=0.15,
    flatness=0.0,
    delay_seconds=(2, 15),
    malformed_rate=0.001,
    resend_rate=0.0,
    min_classification=Classification.CONFIDENTIAL,
)
REPORT_PHISHING = SourceSpec(
    id="report-phishing",
    product='"Report phishing" mailbox',
    weekday_volume=45,
    weekend_factor=0.2,
    flatness=0.0,
    delay_seconds=(5, 60),
    malformed_rate=0.0,
    resend_rate=0.0,
)
PORTAL = SourceSpec(
    id="portal",
    product="KNOTS staff portal",
    weekday_volume=0,
    weekend_factor=0.0,
    flatness=0.0,
    delay_seconds=(0, 2),
    malformed_rate=0.0,
    resend_rate=0.0,
)

SOURCES: tuple[SourceSpec, ...] = (
    SENTINEL,
    DEFENDER_XDR,
    DEFENDER_OFFICE,
    ENTRA_PROTECTION,
    FORTIANALYZER,
    DLP_GATEWAY,
    REPORT_PHISHING,
    PORTAL,
)
SOURCE_IDS: tuple[str, ...] = tuple(spec.id for spec in SOURCES)
SOURCE_PRODUCTS: dict[str, str] = {spec.id: spec.product for spec in SOURCES}
GENERATED: tuple[SourceSpec, ...] = tuple(s for s in SOURCES if s.weekday_volume > 0)
"""The sources the simulator generates (not the portal)."""


def spec_for(source_id: str) -> SourceSpec:
    for spec in SOURCES:
        if spec.id == source_id:
            return spec
    msg = f"unknown signal source {source_id!r}"
    raise KeyError(msg)
