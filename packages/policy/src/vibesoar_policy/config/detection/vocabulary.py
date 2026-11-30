"""What code fixes for the ``detection`` domain (ADR 0025 S3): no document changes these.

- **The floors** of every suppression, operational or standing: never ``high`` or
  ``critical`` (SG1); alerts and events only, never a reported mail, a portal report or
  the sources ``report-phishing``, ``portal`` and ``dlp-gateway`` (SG2, operational
  suppressions; the standing table keeps KN-013's own floors, which cover DLP monitoring
  mode); never longer than 90 days (SG5).
- **The ceilings of the content values** (SG13): ``maxDays`` 90, ``maxActive`` 1000,
  ``maxActivePerSource`` 100, ``lookbackDays`` at least 7, ``volumeReviewPerDay`` at most
  50 000, and at most 90 days in all with every renewal.
- **Who may appear** in the document: a width only for the SOC's business roles; the
  ``peer`` list at most ``analyst_l2`` and ``soc_lead`` (the user's decision Q2: "a SOC L2
  analyst and a SOC lead is enough"), never empty.
"""

from typing import Final

from vibesoar_contracts.enums import Role
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import MAX_DAYS_CEILING

DOMAIN: Final = "detection"
SCHEMA_VERSION: Final = 1
DOCUMENTS: Final = ("guardrails", "standing")
OPTIONAL_DOCUMENTS: Final = ("cti",)
"""``cti.yaml`` (AN-032, ADR 0030 CT3 and CT4): the TLP mapping, the outgoing TLP and the
CTI detection rule. Version 1 has none: the rule is off and the TLP floors in code apply."""
CTI_HIGH_FROM_CONFIDENCE: Final = 80
"""The rule's default: ``high`` from this confidence, else ``medium`` (CT3)."""

NEVER_SUPPRESSED: Final = frozenset({SignalSeverity.HIGH, SignalSeverity.CRITICAL})
"""SG1: a severe detection always reaches a person (ADR 0017 section 7)."""
SUPPRESSIBLE_KINDS: Final = frozenset({SignalKind.ALERT, SignalKind.EVENT})
"""SG2: an operational suppression covers alerts and events only."""
NEVER_KINDS: Final = frozenset({SignalKind.REPORTED_MAIL, SignalKind.PORTAL_REPORT})
NEVER_SOURCES: Final = frozenset({"report-phishing", "portal", "dlp-gateway"})
"""SG2: staff reports and DLP hits point at people (the sensitive sources of
``signal_stats``); a reported mail's verdict can be influenced by its sender (KN-013)."""
FALSE_POSITIVE_SEVERITIES: Final = frozenset({SignalSeverity.INFORMATIONAL, SignalSeverity.LOW})
"""KN-013: a standing ``false_positive`` rule covers ``informational`` and ``low`` only."""
DOWNGRADABLE: Final = frozenset({SignalSeverity.MEDIUM})
"""``downgrade`` turns ``medium`` into ``low``; nothing else has a lower priority to go to."""

CREATOR_ROLES: Final = frozenset(
    {Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD}
)
"""The SOC's business roles: only these may have a width (``width_for_non_business_role``)."""
PEER_ROLES: Final = frozenset({Role.ANALYST_L2, Role.SOC_LEAD})
"""Q2: the peer step is an L2 analyst or a SOC lead, never more roles than those."""
NEVER_CREATE_OR_APPROVE: Final = frozenset({Role.PLATFORM_ADMIN, Role.AUDITOR})
"""SG9 (G6, G7): ``platform_admin`` and ``auditor`` never create or approve a suppression;
``employee`` gives no right either (it is never a creator or peer role)."""

CEILING_MAX_DAYS: Final = MAX_DAYS_CEILING
CEILING_MAX_ACTIVE: Final = 1000
CEILING_MAX_ACTIVE_PER_SOURCE: Final = 100
FLOOR_LOOKBACK_DAYS: Final = 7
CEILING_LOOKBACK_DAYS: Final = 90
CEILING_VOLUME_REVIEW_PER_DAY: Final = 50_000
CEILING_REQUEST_LAPSE_HOURS: Final = 168
CEILING_PREVIEW_PER_DAY: Final = 50_000
MAX_ROLE_ENTITIES: Final = 50
MAX_STANDING_RULES: Final = 500
