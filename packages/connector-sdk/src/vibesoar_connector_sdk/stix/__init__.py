"""STIX 2.1 handling outside the notebooks (ADR 0030 CT2, CT3, CT9; AN-032).

The STIX subset and the pattern parser live in the Silver notebook
``capabilities/detection/silver/silver-taxii-cti.ipynb``: a notebook may import the SDK,
Pydantic and the standard library only (``knots.notebook.ALLOWED_IMPORTS``), so its parser
is its own code. What KNOTS code does with the Silver rows is here, pure, for the worker:

- :mod:`.book`: the indicator book (aliases, the newest version wins, history rows,
  ``unchanged``, the state and its changes);
- :mod:`.graph`: the ``cti.<instance>`` attribute of an entity;
- :mod:`.rule`: the detection rule "traffic or DNS to an active CTI indicator";
- :mod:`.counts`: ``cti.ingested``.
"""

from vibesoar_connector_sdk.stix.book import (
    ChangeKind,
    Indicator,
    IndicatorBook,
    IndicatorState,
    Outcome,
    StateChange,
    change_between,
    content_hash,
    state_at,
)
from vibesoar_connector_sdk.stix.counts import IngestCounts
from vibesoar_connector_sdk.stix.graph import attribute_name, cti_attribute, entity_classification
from vibesoar_connector_sdk.stix.rule import (
    DEFAULT_RULE,
    CtiDetection,
    CtiRule,
    IndicatorHit,
    RuleSource,
    destination_entities,
    detect,
    entity_of,
    hits_of,
)

__all__ = [
    "DEFAULT_RULE",
    "ChangeKind",
    "CtiDetection",
    "CtiRule",
    "Indicator",
    "IndicatorBook",
    "IndicatorHit",
    "IndicatorState",
    "IngestCounts",
    "Outcome",
    "RuleSource",
    "StateChange",
    "attribute_name",
    "change_between",
    "content_hash",
    "cti_attribute",
    "destination_entities",
    "detect",
    "entity_classification",
    "entity_of",
    "hits_of",
    "state_at",
]
