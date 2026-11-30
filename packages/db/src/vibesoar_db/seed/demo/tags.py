"""The team tag catalog and a few team tags on seeded work items (LV-014, LIVE L12).

The SOC leads K. Zimmermann and P. Frei keep the catalog. Eight team tags, one of them
retired (``phishing-campaign-2026-08``: inactive, stays on its work items, cannot be
added again). The system tags ``testing`` and ``migrated-history`` come from migration
0014 and are not seeded here; ``migrated-history`` is applied by LV-020.

Self-contained on purpose: a tag on a work item the seed does not have (LV-020 removes
the live cases) is skipped, so this module never breaks a smaller seed.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from vibesoar_contracts.tags import TagColor, TagKind
from vibesoar_db.seed.demo.model import SEEDED_AT

type Row = dict[str, object]

CATALOG_OWNER = "kzimmermann"
TAGGED_AFTER = timedelta(hours=2)
"""A seeded tag was added this long after its work item was created."""


@dataclass(frozen=True)
class SeedTag:
    id: str
    label: str
    description: str
    color: TagColor
    active: bool = True


@dataclass(frozen=True)
class SeedTicketTag:
    ticket_id: str
    tag_id: str
    added_by: str


CATALOG: tuple[SeedTag, ...] = (
    SeedTag(
        "phishing-campaign-2026-10",
        "Phishing campaign 2026-10",
        "Invoice and payroll phishing waves of October 2026 and their follow-ups.",
        TagColor.ACCENT,
    ),
    SeedTag(
        "phishing-campaign-2026-08",
        "Phishing campaign 2026-08",
        "Parcel notification phishing of August 2026. Closed campaign.",
        TagColor.NEUTRAL,
        active=False,
    ),
    SeedTag(
        "third-party",
        "Third party",
        "A supplier, service provider or vendor is involved (DORA ICT third-party risk).",
        TagColor.WARNING,
    ),
    SeedTag(
        "regulator-visible",
        "Regulator visible",
        "Reported to or likely to be seen by FINMA, BACS or a DORA authority.",
        TagColor.DANGER,
    ),
    SeedTag(
        "lessons-learned",
        "Lessons learned",
        "Review in the next lessons-learned session of the SOC.",
        TagColor.SUCCESS,
    ),
    SeedTag("ddos", "DDoS", "Denial of service against bank services.", TagColor.WARNING),
    SeedTag(
        "insider",
        "Insider",
        "An employee or contractor is the suspected actor.",
        TagColor.DANGER,
    ),
    SeedTag(
        "false-positive",
        "False positive",
        "Confirmed false positive; tune the detection.",
        TagColor.NEUTRAL,
    ),
)

TICKET_TAGS: tuple[SeedTicketTag, ...] = (
    SeedTicketTag("SEC-INC-48213", "phishing-campaign-2026-10", "rkeller"),
    SeedTicketTag("SEC-INC-48219", "phishing-campaign-2026-10", "avogel"),
    SeedTicketTag("SEC-HUN-48228", "phishing-campaign-2026-10", "rkeller"),
    SeedTicketTag("SEC-INC-48249", "phishing-campaign-2026-10", "avogel"),
    SeedTicketTag("SEC-RPT-48248", "phishing-campaign-2026-10", "avogel"),
    SeedTicketTag("SEC-INC-46850", "phishing-campaign-2026-08", "avogel"),
    SeedTicketTag("SEC-INC-48226", "third-party", "pfrei"),
    SeedTicketTag("SEC-INC-47920", "third-party", "rkeller"),
    SeedTicketTag("FW-REQ-48185", "third-party", "pfrei"),
    SeedTicketTag("SEC-INC-48243", "regulator-visible", "pfrei"),
    SeedTicketTag("SEC-INC-48263", "regulator-visible", "pfrei"),
    SeedTicketTag("SEC-INC-47805", "regulator-visible", "pfrei"),
    SeedTicketTag("SEC-FND-47640", "regulator-visible", "kzimmermann"),
    SeedTicketTag("SEC-INC-48243", "ddos", "rkeller"),
    SeedTicketTag("SEC-INC-47805", "lessons-learned", "kzimmermann"),
    SeedTicketTag("SEC-INC-48130", "lessons-learned", "kzimmermann"),
    SeedTicketTag("SEC-PRB-47890", "lessons-learned", "kzimmermann"),
    SeedTicketTag("SEC-INC-47350", "insider", "pfrei"),
    SeedTicketTag("SEC-HUN-47720", "insider", "pfrei"),
    SeedTicketTag("SEC-INC-47460", "false-positive", "avogel"),
    SeedTicketTag("SEC-PRB-47400", "false-positive", "kzimmermann"),
)
"""In order: the October phishing campaign, from the first report to the playbook problem
(and one of August); third parties; cases seen by a regulator; closed cases for the next
lessons-learned session; then insider and false-positive cases."""


def tag_rows() -> list[Row]:
    """The catalog entries (``tags``), kind ``team``."""
    return [
        {
            "id": t.id,
            "label": t.label,
            "description": t.description,
            "kind": TagKind.TEAM,
            "color": t.color,
            "active": t.active,
            "created_by": CATALOG_OWNER,
            "created_at": SEEDED_AT,
            "updated_by": CATALOG_OWNER,
            "updated_at": SEEDED_AT,
        }
        for t in CATALOG
    ]


def tagged_at(ticket_id: str, created_at: datetime) -> datetime | None:
    """When the seed put its team tags on the work item created at ``created_at``,
    ``None`` without one. Adding a team tag moves the work item's ``updatedAt``
    (``vibesoar_api.tags.service.add_ticket_tag``, AN-111); the system tag
    ``migrated-history`` does not: KNOTS sets system tags with the row, as detection does."""
    if any(t.ticket_id == ticket_id for t in TICKET_TAGS):
        return created_at + TAGGED_AFTER
    return None


def ticket_tag_rows(created_at: Mapping[str, datetime]) -> list[Row]:
    """``ticket_tags`` for the seeded work items in ``created_at`` (ID to creation time);
    tags on other work items are skipped."""
    return [
        {
            "ticket_id": t.ticket_id,
            "tag_id": t.tag_id,
            "added_by": t.added_by,
            "added_at": created_at[t.ticket_id] + TAGGED_AFTER,
        }
        for t in TICKET_TAGS
        if t.ticket_id in created_at
    ]
