"""Threat intelligence kinds (read only): the reputation of an IP, a domain or a file hash.
The params model moved verbatim from ``vibesoar_connectors_mock.threat_intel``.
"""

from pydantic import Field

from vibesoar_connector_sdk.kinds.base import QueryKind, QueryParams


class IndicatorQuery(QueryParams):
    value: str = Field(min_length=1, max_length=253, pattern=r"^[^\s/]+$")


INDICATOR = QueryKind(namespace="intel", name="indicator", params_model=IndicatorQuery)

QUERIES = (INDICATOR,)
