"""RD-001 (ADR 0020 U4): every seeded team carries the topic of
``docs/history/redesign/REDESIGN_BACKLOG.md`` section 2, in the seed data and in the seeded
database."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from vibesoar_contracts.enums import Capability, Topic
from vibesoar_db.models import AssignmentGroup
from vibesoar_db.seed.demo import org

from .conftest import SeededDatabase

SECTION_2 = {
    "soc-l1": ("SOC L1", Capability.DETECTION, Topic.DETECTION_RESPONSE),
    "soc-l2": ("SOC L2", Capability.DETECTION, Topic.DETECTION_RESPONSE),
    "soc-leads": ("SOC Leads", Capability.ORCHESTRATION, Topic.DETECTION_RESPONSE),
    "insider-risk": ("Insider Risk", Capability.UEBA, Topic.DETECTION_RESPONSE),
    "malware-analysis": ("Malware Analysis", Capability.SANDBOX, Topic.DETECTION_RESPONSE),
    "network-security": ("Network Security", Capability.FIREWALL_POLICY, Topic.NETWORK_FIREWALL),
    "iam": ("Identity & Access Management", Capability.IDENTITY, Topic.IDENTITY),
    "service-desk": ("IT Service Desk", Capability.TICKETING, Topic.IDENTITY),
    "vulnerability-management": (
        "Vulnerability Management",
        Capability.TICKETING,
        Topic.EXPOSURE,
    ),
    "dpo-ch": ("DPO Switzerland", Capability.TICKETING, Topic.DATA_PROTECTION),
    "dpo-eu": ("DPO EU subsidiary", Capability.TICKETING, Topic.DATA_PROTECTION),
    "hr-er": ("HR Employee Relations", Capability.TICKETING, Topic.HR_LEGAL),
    "legal": ("Legal", Capability.TICKETING, Topic.HR_LEGAL),
}
"""The table "The teams and their topics" of the redesign backlog, section 2; the DPO teams
of ADR 0028 PD7 (AN-015), topic ``data_protection``; and HR and Legal (ADR 0029 IR5, IR7,
AN-026), whose queues stay empty, with their own topic ``hr_legal`` (AN-063), never Insider
Risk's."""

PENDING_DEMO_TOPICS: dict[Topic, str] = {}
"""Topics of the contract that the demo seed has no team of yet, by the issue that seeds
one. The owning issue removes its entry when it seeds the team; the test below fails if a
pending topic is seeded or a seeded topic is still listed. ``data_protection`` came with
AN-015's DPO teams (``dpo-ch``, ``dpo-eu``)."""


def test_every_seeded_team_has_the_topic_of_section_2() -> None:
    assert {g.id: (g.name, g.capability, g.topic) for g in org.GROUPS} == SECTION_2


def test_every_topic_has_a_seeded_team() -> None:
    assert {g.topic for g in org.GROUPS} == set(Topic) - set(PENDING_DEMO_TOPICS)


def test_the_seeded_database_holds_the_topics(demo_db: SeededDatabase) -> None:
    with Session(demo_db.engine) as session:
        rows = session.execute(
            select(AssignmentGroup.id, AssignmentGroup.topic).where(
                AssignmentGroup.id.in_(sorted(SECTION_2))
            )
        ).all()
    assert {group_id: topic for group_id, topic in rows} == {
        group_id: topic for group_id, (_, _, topic) in SECTION_2.items()
    }
