"""Classification order and clearance (NFR-07). Mirrors ``classification_rank()`` in the DB."""

from collections.abc import Set

from vibesoar_contracts.enums import Classification, EntityKind, Role, TicketType
from vibesoar_policy.active import active_attributes, active_policy
from vibesoar_policy.model import GRANT_READ_PREFIX, GRANT_REVEAL_PREFIX, Subject

RANK: dict[Classification, int] = {
    Classification.INTERNAL: 1,
    Classification.CONFIDENTIAL: 2,
    Classification.CID: 3,
}

PORTAL_ROLES = frozenset({Role.EMPLOYEE})
"""Roles that only use the staff portal: own items, requester view (ADR 0012)."""

BUSINESS_ROLES = frozenset(Role) - {Role.PLATFORM_ADMIN} - PORTAL_ROLES
"""Roles that work with business data. ``platform_admin`` sees none by default.

``employee`` is deliberately not one (KN-003): a subject whose only roles are ``employee``
(and ``platform_admin``) is held at ``internal`` clearance whatever the identity provider
says, gets nothing from ``ticket:``, ``reveal:`` or entity grants, and never reads a
``cid`` ticket masked. Paths that filter by clearance alone (entity search, for example)
therefore show such a subject no more than ``internal`` data, and ``employee`` added to an
admin never lifts the ``platform_admin`` ban. Portal items an employee should follow are
created ``internal``; an item raised above that disappears from their view (404, fail
closed)."""


CASE_ROLES = frozenset({Role.HR_CASE_OFFICER, Role.LEGAL_COUNSEL})
"""HR and Legal in insider cases (ADR 0029 IR3). Business roles for clearance (they read
confidential and ``cid`` cases, masked without ``cid`` clearance), but never through a
grant: a ``ticket:``, ``reveal:`` or entity grant gives a case role nothing, so they read
no other ticket. ``vocabulary.CASE_ROLES`` is the same set."""


def _grant_roles(subject: Subject) -> frozenset[Role]:
    return frozenset(subject.roles) - CASE_ROLES


def rank(classification: Classification) -> int:
    return RANK[classification]


BOUND_CID_ROLES = frozenset({Role.APPROVER})
"""Roles that are bound by a ``groupBoundApprovers`` team (ADR 0028 PD7). A bound
approver's ``cid`` clearance counts only on the tickets its role reveals per type
(``revealByTicketType``: the DPO team's breaches, AN-046); everywhere else it is held at
``confidential``."""


INSIDER_TOPIC = "insider"
"""The need-to-know topic of the teams that own insider risk (``vocabulary.INSIDER_TOPIC``,
the same string; ADR 0029 IR3)."""


def insider_groups() -> frozenset[str]:
    """The groups of the teams that own insider risk under the active version: the teams
    ``needToKnow.insider.grantedToTeams`` names and their IdP groups (``insider-risk`` in
    the demo). Empty while no version names them (the baseline, C14)."""
    attributes = active_attributes()
    holder = attributes.need_to_know.get(INSIDER_TOPIC)
    if holder is None:
        return frozenset()
    found: set[str] = set(holder.granted_to_teams)
    for team in holder.granted_to_teams:
        spec = attributes.teams.get(team)
        if spec is not None:
            found.update(spec.idp_groups)
    return frozenset(found)


_TEAM_GROUPS: list[tuple[object, frozenset[str]]] = []
"""The last attributes :func:`team_groups` was asked about and its answer: every decision
asks (``clearance``), and the attributes change only with a version. The entry keeps the
attributes object alive, so an identity match is the same version's."""


def team_groups() -> frozenset[str]:
    """Every team of the active version's attributes and its IdP groups: what counts as
    a team for :func:`ceiling_clearance`. An IdP group no team maps (a bank-wide directory
    group such as ``all-staff``) is no team (AN-090)."""
    attributes = active_attributes()
    cached = _TEAM_GROUPS[0] if _TEAM_GROUPS else None
    if cached is not None and cached[0] is attributes:
        return cached[1]
    found: set[str] = set(attributes.teams)
    for spec in attributes.teams.values():
        found.update(spec.idp_groups)
    answer = frozenset(found)
    _TEAM_GROUPS[:] = [(attributes, answer)]
    return answer


def ceiling_clearance(
    held: Classification,
    roles: Set[Role],
    group_ids: Set[str],
    bound_groups: Set[str],
    *,
    on_revealed_type: bool = False,
    insider_teams: Set[str] = frozenset(),
    on_case: bool = False,
    known_teams: Set[str] | None = None,
) -> Classification:
    """The limits in code on an IdP's ``cid`` (AN-046, AN-047). Never raises a clearance.

    - **The bound approver** (AN-046): a role set whose only business role is an active
      ``approver`` of a bound group (the DPO working as DPO) keeps ``cid`` only
      ``on_revealed_type``: a ticket type one of its roles reveals per type after the
      floor (``PolicySet.reveal_scope``). Everywhere else it is held at ``confidential``,
      so the parent incident and every other ``cid`` item stay masked. With another
      business role active, that role's own rules and clearance decide (the approver's
      general ``cid.reveal`` still never applies: ``engine.can``, ``approver_group_bound``).
    - **The insider investigator** (AN-047, ADR 0029 IR3): a person with a business role
      whose groups are all ``insider_teams`` (the teams that own insider risk and their IdP
      groups, :func:`insider_groups`) keeps ``cid`` only ``on_case``: an ``insider_case``.
      Every other ``cid`` ticket (the team's own incidents included), signal or entity is
      held at ``confidential``: read masked or not at all, never revealed. A person also in
      another team keeps what the IdP says (that team's work decides). Only teams count
      (``known_teams``, :func:`team_groups`): a directory group no team maps never lifts
      the limit (AN-090). While no version names insider teams, nobody is limited (ADR
      0029, the C14 residual).

    Anyone else, general approvers and data owners included, keeps what the IdP says.
    :func:`clearance` (and so row level security), :func:`type_clearance` and the impact
    report (``impact.permissions``) all ask here."""
    if held is not Classification.CID:
        return held
    if (
        not on_revealed_type
        and roles & BOUND_CID_ROLES
        and frozenset(roles) & BUSINESS_ROLES <= BOUND_CID_ROLES
        and frozenset(group_ids) & frozenset(bound_groups)
    ):
        return Classification.CONFIDENTIAL
    teams = frozenset(group_ids)
    if known_teams is not None:
        teams &= frozenset(known_teams) | frozenset(insider_teams)
    if (
        not on_case
        and insider_teams
        and teams
        and frozenset(roles) & BUSINESS_ROLES
        and teams <= frozenset(insider_teams)
    ):
        return Classification.CONFIDENTIAL
    return held


def clearance(subject: Subject) -> Classification:
    """The highest classification the subject may read without an explicit grant.

    A subject without a business role (for example a pure ``platform_admin``) is held at
    ``internal`` whatever the identity provider says. A bound approver and an insider
    investigator are held below ``cid`` here (:func:`ceiling_clearance`); on their team's
    breaches or cases :func:`type_clearance` decides.
    """
    if not has_business_role(subject):
        return Classification.INTERNAL
    return ceiling_clearance(
        subject.max_classification,
        frozenset(subject.roles),
        frozenset(subject.group_ids),
        active_policy().group_bound_approvers,
        insider_teams=insider_groups(),
        known_teams=team_groups(),
    )


def reveals_type(subject: Subject, ticket_type: TicketType | None) -> bool:
    """Whether a role of the subject reveals ``ticket_type`` per type after the floor
    (``revealByTicketType``, ``PolicySet.reveal_scope``)."""
    if ticket_type is None:
        return False
    policy = active_policy()
    return any(
        policy.reveal_scope(role, ticket_type, subject.group_ids) is not None
        for role in subject.roles
    )


def type_clearance(subject: Subject, ticket_type: TicketType | None) -> Classification:
    """The clearance on a ticket of ``ticket_type``: :func:`clearance`, except that a bound
    approver keeps the IdP's ``cid`` on a type its role reveals per type (AN-046) and an
    insider investigator on ``insider_case`` (AN-047)."""
    if not has_business_role(subject):
        return Classification.INTERNAL
    return ceiling_clearance(
        subject.max_classification,
        frozenset(subject.roles),
        frozenset(subject.group_ids),
        active_policy().group_bound_approvers,
        on_revealed_type=reveals_type(subject, ticket_type),
        insider_teams=insider_groups(),
        known_teams=team_groups(),
        on_case=ticket_type is TicketType.INSIDER_CASE,
    )


def row_clearance(subject: Subject) -> Classification:
    """The clearance row level security gets (``vibesoar.max_classification``): the widest
    :func:`type_clearance` of any ticket type. For a bound approver whose role reveals
    breaches that is ``cid``, so the database returns its team's ``cid`` breaches and
    accepts the raise of one to ``cid`` (AN-046); for an insider investigator it is
    ``cid`` too, so the database returns its team's ``cid`` cases (AN-047). The engine and
    the serializers keep the limit per ticket (every other ``cid`` item masked or hidden).
    For everyone else it is :func:`clearance`."""
    if not has_business_role(subject):
        return Classification.INTERNAL
    return max(
        (type_clearance(subject, t) for t in TicketType),
        key=rank,
    )


def type_cleared_for(
    subject: Subject, classification: Classification, ticket_type: TicketType | None
) -> bool:
    """:func:`cleared_for` on a ticket of ``ticket_type`` (:func:`type_clearance`)."""
    return rank(classification) <= rank(type_clearance(subject, ticket_type))


def cleared_for(subject: Subject, classification: Classification) -> bool:
    return rank(classification) <= rank(clearance(subject))


def ticket_grant(ticket_id: str) -> str:
    """The grant string for need-to-know read of one ticket (CID stays masked)."""
    return f"{GRANT_READ_PREFIX}{ticket_id}"


def reveal_grant(ticket_id: str) -> str:
    """The grant string for need-to-know read of one ticket with CID unmasked."""
    return f"{GRANT_REVEAL_PREFIX}{ticket_id}"


def has_business_role(subject: Subject) -> bool:
    return bool(subject.roles & BUSINESS_ROLES)


def has_reveal_grant(subject: Subject, ticket_id: str | None) -> bool:
    """Reveal grants count only for a subject with a role outside the staff portal: a
    business role, or ``platform_admin`` (the explicit, audited way to show one ticket to
    an admin). A portal-only subject (``employee``) gets nothing from any grant (security
    review L6), so a grant can never widen the requester view."""
    return (
        ticket_id is not None
        and bool(_grant_roles(subject) - PORTAL_ROLES)
        and reveal_grant(ticket_id) in subject.grants
    )


def has_read_grant(subject: Subject, ticket_id: str | None) -> bool:
    """A plain read grant needs a business role: it never lifts the ``platform_admin``
    ban on business data. A reveal grant implies read."""
    if ticket_id is None or not subject.roles:
        return False
    if has_reveal_grant(subject, ticket_id):
        return True
    return (
        bool(_grant_roles(subject) & BUSINESS_ROLES) and ticket_grant(ticket_id) in subject.grants
    )


def readable_grants(subject: Subject) -> frozenset[str]:
    """Ticket IDs the subject may read by grant, as ``has_read_grant`` decides."""
    ids: set[str] = set()
    for grant in subject.grants:
        if grant.startswith(GRANT_REVEAL_PREFIX):
            ids.add(grant.removeprefix(GRANT_REVEAL_PREFIX))
        elif grant.startswith(GRANT_READ_PREFIX):
            ids.add(grant.removeprefix(GRANT_READ_PREFIX))
    return frozenset(i for i in ids if has_read_grant(subject, i))


ENTITY_KINDS = frozenset(k.value for k in EntityKind)


def readable_entity_grants(subject: Subject) -> frozenset[str]:
    """Entity IDs (``<kind>:<key>``, lower case) the subject may read by grant.

    Only grants whose prefix is an entity kind count, so ticket, reveal and need-to-know
    grants never name an entity. Like ticket read grants they need a business role:
    they never lift the ``platform_admin`` ban on business data.
    """
    if not _grant_roles(subject) & BUSINESS_ROLES:
        return frozenset()
    ids: set[str] = set()
    for grant in subject.grants:
        kind, sep, key = grant.partition(":")
        if sep and key and kind.lower() in ENTITY_KINDS:
            ids.add(grant.lower())
    return frozenset(ids)
