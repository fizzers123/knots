"""Serializers mask CID without need-to-know (NFR-07)."""

from datetime import UTC, datetime

from vibesoar_api.authz import serialize_activity, serialize_ticket, ticket_resource
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.activity import ActivityEntry
from vibesoar_contracts.enums import ActivityKind, Classification, Priority, Role, TicketType
from vibesoar_contracts.tickets import NEVER_MASKED, Ticket, TicketMaskedField
from vibesoar_markdown import render
from vibesoar_policy import CID_MASK

NOW = datetime(2026, 10, 29, 8, 0, tzinfo=UTC)
CID_TITLE = "Login anomaly for client Fictional Client AG"

TICKET = Ticket(
    id="SEC-INC-47702",
    type=TicketType.INCIDENT,
    title=CID_TITLE,
    description_md="Client Fictional Client AG called the hotline.",
    state="in_progress",
    priority=Priority.HIGH,
    classification=Classification.CID,
    cid_fields=[TicketMaskedField.TITLE, TicketMaskedField.DESCRIPTION_MD],
    assignment_group_id="soc-l2",
    assignee_id="rkeller",
    created_at=NOW,
)
ENTRY = ActivityEntry(
    id="00000000-0000-4000-8000-000000000001",
    ticket_id="SEC-INC-47702",
    kind=ActivityKind.COMMENT,
    actor_id="rkeller",
    text_md="Spoke to Fictional Client AG.",
    classification=Classification.CID,
    contains_cid=True,
    created_at=NOW,
)


def principal(
    user_id: str,
    *roles: Role,
    groups: frozenset[str] = frozenset(),
    clearance: Classification = Classification.CID,
    grants: frozenset[str] = frozenset(),
) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id,
        roles=frozenset(roles),
        group_ids=groups,
        max_classification=clearance,
        grants=grants,
    )


ASSIGNEE = principal("rkeller", Role.ANALYST_L2)
AUDITOR = principal("auditor1", Role.AUDITOR)
OTHER_ANALYST = principal("avogel", Role.ANALYST_L1, groups=frozenset({"soc-l1"}))
UNCLEARED_MEMBER = principal(
    "lmeier", Role.ANALYST_L2, groups=frozenset({"soc-l2"}), clearance=Classification.CONFIDENTIAL
)
GRANTED_ADMIN = principal(
    "admin1", Role.PLATFORM_ADMIN, grants=frozenset({"reveal:ticket:SEC-INC-47702"})
)


def test_assignee_with_cid_clearance_sees_cid() -> None:
    body = serialize_ticket(TICKET, ASSIGNEE, created_by=None)
    assert body["title"] == CID_TITLE
    assert body["assignmentGroupId"] == "soc-l2"


def test_auditor_sees_masked_cid() -> None:
    body = serialize_ticket(TICKET, AUDITOR, created_by=None)
    assert body["title"] == CID_MASK
    assert body["descriptionMd"] == CID_MASK
    assert body["id"] == "SEC-INC-47702"
    assert "Fictional Client" not in str(body)


def test_group_member_without_cid_clearance_sees_masked_cid() -> None:
    assert serialize_ticket(TICKET, UNCLEARED_MEMBER, created_by=None)["title"] == CID_MASK


def test_unrelated_analyst_sees_masked_cid() -> None:
    assert serialize_ticket(TICKET, OTHER_ANALYST, created_by=None)["title"] == CID_MASK


def test_data_owner_sees_cid() -> None:
    owner = principal("rhuber", Role.APPROVER)
    assert serialize_ticket(TICKET, owner, created_by=None)["title"] == CID_MASK
    assert (
        serialize_ticket(TICKET, owner, data_owner_id="rhuber", created_by=None)["title"]
        == CID_TITLE
    )


def test_explicit_grant_reveals_cid() -> None:
    assert serialize_ticket(TICKET, GRANTED_ADMIN, created_by=None)["title"] == CID_TITLE


def test_ticket_without_cid_fields_is_unchanged() -> None:
    plain = TICKET.model_copy(
        update={"cid_fields": [], "classification": Classification.INTERNAL, "title": "Plain"}
    )
    assert serialize_ticket(plain, AUDITOR, created_by=None)["title"] == "Plain"


def test_activity_text_is_masked_without_need_to_know() -> None:
    resource = ticket_resource(TICKET, created_by=None)
    assert serialize_activity(ENTRY, AUDITOR, resource)["textMd"] == CID_MASK
    assert serialize_activity(ENTRY, ASSIGNEE, resource)["textMd"] == ENTRY.text_md


def test_activity_without_cid_is_unchanged() -> None:
    lower = TICKET.model_copy(update={"cid_fields": [], "classification": Classification.INTERNAL})
    entry = ENTRY.model_copy(
        update={
            "contains_cid": False,
            "classification": Classification.INTERNAL,
            "text_md": "Isolated device.",
        }
    )
    body = serialize_activity(entry, AUDITOR, ticket_resource(lower, created_by=None))
    assert body["textMd"] == "Isolated device."


def test_cid_ticket_without_cid_fields_masks_free_text() -> None:
    """MEDIUM 5: fail closed when ``cidFields`` is empty."""
    bare = TICKET.model_copy(update={"cid_fields": []})
    body = serialize_ticket(bare, AUDITOR, created_by=None)
    assert body["title"] == CID_MASK
    assert body["descriptionMd"] == CID_MASK
    assert serialize_ticket(bare, ASSIGNEE, created_by=None)["title"] == CID_TITLE


def test_read_grant_alone_does_not_unmask() -> None:
    reader = principal("avogel", Role.ANALYST_L1, grants=frozenset({"ticket:SEC-INC-47702"}))
    assert serialize_ticket(TICKET, reader, created_by=None)["title"] == CID_MASK


def test_activity_of_cid_ticket_is_masked_even_without_contains_cid() -> None:
    entry = ENTRY.model_copy(
        update={
            "contains_cid": False,
            "classification": Classification.INTERNAL,
            "entity_ref": "user:client-fictional",
            "event_ref": "evt-fictional-client",
        }
    )
    resource = ticket_resource(TICKET, created_by=None)
    body = serialize_activity(entry, AUDITOR, resource)
    assert body["textMd"] == CID_MASK
    assert body["entityRef"] is None
    assert body["eventRef"] is None
    revealed = serialize_activity(entry, ASSIGNEE, resource)
    assert revealed["entityRef"] == "user:client-fictional"


def test_cid_activity_entry_on_lower_ticket_is_masked() -> None:
    lower = TICKET.model_copy(update={"cid_fields": [], "classification": Classification.INTERNAL})
    entry = ENTRY.model_copy(update={"contains_cid": False, "entity_ref": "user:client-x"})
    body = serialize_activity(entry, AUDITOR, ticket_resource(lower, created_by=None))
    assert body["textMd"] == CID_MASK
    assert body["entityRef"] is None


def test_masked_fields_name_every_value_replaced_for_the_reader() -> None:
    for reader in (AUDITOR, OTHER_ANALYST, UNCLEARED_MEMBER):
        body = serialize_ticket(TICKET, reader, created_by=None)
        assert body["maskedFields"] == ["title", "descriptionMd"], reader.user_id


def test_a_cleared_reader_gets_an_empty_list() -> None:
    for reader in (ASSIGNEE, GRANTED_ADMIN):
        body = serialize_ticket(TICKET, reader, created_by=None)
        assert body["title"] == CID_TITLE
        assert body["maskedFields"] == [], reader.user_id
    internal = TICKET.model_copy(update={"classification": Classification.CONFIDENTIAL})
    internal = internal.model_copy(update={"cid_fields": []})
    assert serialize_ticket(internal, AUDITOR, created_by=None)["maskedFields"] == []


def test_a_real_text_equal_to_the_marker_is_never_named() -> None:
    marker = TICKET.model_copy(update={"title": CID_MASK})
    assert serialize_ticket(marker, ASSIGNEE, created_by=None)["maskedFields"] == []
    assert serialize_ticket(marker, ASSIGNEE, created_by=None)["title"] == CID_MASK
    assert serialize_ticket(marker, AUDITOR, created_by=None)["maskedFields"] == [
        "title",
        "descriptionMd",
    ]


def test_the_masked_fields_validate_against_the_contract() -> None:
    body = serialize_ticket(TICKET, AUDITOR, created_by=None)
    assert Ticket.model_validate(body).masked_fields == ["title", "descriptionMd"]


def test_every_ticket_field_is_maskable_or_named_never_masked() -> None:
    """``cidFields`` may name any field a ``cid`` ticket's CID can sit in (``dueAt``,
    ``assigneeId``, ``sla``, ...): the closed enum covers every field of the contract but
    the ones ``NEVER_MASKED`` names, so no replaced field can fall outside ``maskedFields``."""
    names = {field.alias or name for name, field in Ticket.model_fields.items()}
    assert {str(f) for f in TicketMaskedField} == names - NEVER_MASKED
    assert names >= NEVER_MASKED


def test_a_non_text_cid_field_is_named_when_replaced() -> None:
    ticket = TICKET.model_copy(
        update={"cid_fields": [TicketMaskedField.ASSIGNEE_ID, TicketMaskedField.DUE_AT]}
    )
    body = serialize_ticket(ticket, AUDITOR, created_by=None)
    assert body["assigneeId"] is None, "AN-085: withheld, never the marker"
    assert body["dueAt"] is None, "an absent value is never invented"
    assert body["maskedFields"] == ["title", "descriptionMd", "assigneeId"]


def test_description_html_is_rendered_from_the_masked_description() -> None:
    """``descriptionHtml`` is never in ``TicketMaskedField`` (``NEVER_MASKED``): it is always
    rendered from ``descriptionMd`` as shown, so it is masked exactly with it."""
    masked = serialize_ticket(TICKET, AUDITOR, created_by=None)
    assert masked["maskedFields"] == ["title", "descriptionMd"]
    assert masked["descriptionHtml"] == render(CID_MASK)
    assert "Fictional Client" not in str(masked["descriptionHtml"])
    cleared = serialize_ticket(TICKET, ASSIGNEE, created_by=None)
    assert cleared["descriptionHtml"] == render(TICKET.description_md)
