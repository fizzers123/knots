"""The sources the statistics list, with their product names (no business data).

By default the demo's sources (``vibesoar_connectors_mock.sources``, static data only) and
the VS-020 detection connector. A deployment configures its own with ``configure``.
``continuous``: the source normally delivers every hour, so a long silence is an outage;
the portal and the Defender for Endpoint alert path can be quiet for a day.
"""

from dataclasses import dataclass

from vibesoar_connectors_mock.sources import SOURCES


@dataclass(frozen=True)
class SourceInfo:
    id: str
    product: str
    continuous: bool = True


DEFAULT: tuple[SourceInfo, ...] = (
    *(SourceInfo(s.id, s.product, continuous=s.weekday_volume >= 24) for s in SOURCES),
    SourceInfo("defender-endpoint", "Microsoft Defender for Endpoint", continuous=False),
)

_sources: dict[str, SourceInfo] = {s.id: s for s in DEFAULT}


def configure(sources: tuple[SourceInfo, ...] | None) -> None:
    """Replace the list (``None``: back to the default)."""
    _sources.clear()
    _sources.update({s.id: s for s in (sources if sources is not None else DEFAULT)})


def known() -> dict[str, SourceInfo]:
    return dict(_sources)


def info(source_id: str) -> SourceInfo:
    return _sources.get(source_id, SourceInfo(source_id, source_id, continuous=False))
