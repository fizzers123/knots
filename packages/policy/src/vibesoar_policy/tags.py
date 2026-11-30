"""Tags on work items (LIVE L12).

- **Nobody** adds or removes a system tag (``testing``, ``migrated-history``), not even
  ``platform_admin`` or ``soc_lead``; KNOTS' own writers set them in system scope, and the
  database refuses everyone else (migration 0014). So nobody can hide a real incident by
  tagging it ``testing``.
- A **team tag** is added or removed by whoever may update the work item
  (``ticket.update``); an inactive team tag can still be removed but not added.
- The **catalog** of team tags is managed by ``soc_lead`` (``tag.manage``).

The API maps ``SYSTEM_TAG`` to 403 ``system_tag``, ``TAG_UNKNOWN`` and ``TAG_INACTIVE``
to 422, and every other refusal like any ``ticket.update`` refusal.
"""

from vibesoar_contracts.tags import SYSTEM_TAGS, TagKind
from vibesoar_policy.engine import can
from vibesoar_policy.model import (
    Action,
    Decision,
    Reason,
    Resource,
    ResourceKind,
    Subject,
    TagFacts,
    deny,
)


def is_system_tag(tag: TagFacts) -> bool:
    return tag.kind is TagKind.SYSTEM or tag.id in SYSTEM_TAGS


def ticket_tag_change(
    subject: Subject, ticket: Resource, tag: TagFacts | None, *, adding: bool
) -> Decision:
    """May ``subject`` add (``adding``) or remove ``tag`` on the work item ``ticket``?"""
    if tag is None:
        return deny(Reason.TAG_UNKNOWN)
    if is_system_tag(tag):
        return deny(Reason.SYSTEM_TAG)
    if adding and not tag.active:
        return deny(Reason.TAG_INACTIVE)
    return can(subject, Action.TICKET_UPDATE, ticket)


def tag_resource(tag: TagFacts) -> Resource:
    return Resource(kind=ResourceKind.TAG, id=tag.id, tag=tag)


def may_manage_tag(subject: Subject, tag: TagFacts) -> Decision:
    """Create (``tag`` is the new one) or change a catalog entry. Never a system tag."""
    return can(subject, Action.TAG_MANAGE, tag_resource(tag))


def may_read_tags(subject: Subject) -> bool:
    return bool(can(subject, Action.TAG_READ, Resource(kind=ResourceKind.TAG)))
