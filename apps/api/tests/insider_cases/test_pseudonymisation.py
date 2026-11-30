"""AN-022 acceptance: no serialized case contains the subject's login, UPN, mail address or
display name (nor their device) for a reader without a reveal. A property test over the
demo case (``SEC-INC-48198``'s subject ``u10227``) and the directory's aliases: generated
texts put every alias, in every case and spacing, inside words, paths, mail links and
JSON, into each place a case holds text (description, comments written through the API,
activity, signals, enrichment sections and attachment names written straight into the
database), and every answer of every case route is searched for every alias."""

import hashlib
import random
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime

import httpx
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.insider_cases.pseudonyms import Pseudonymiser, Subject, entity_names
from vibesoar_contracts.activity import AttachmentKind, AttachmentMediaType, AttachmentScanStatus
from vibesoar_contracts.enums import ActivityKind, Classification, ContextSectionKind, ContextStatus
from vibesoar_contracts.insider import SubjectPseudonym
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.models import ActivityEntry, CommentAttachment, ContextSection, Signal
from vibesoar_db.rls import system_writes

from .conftest import DEVICE, REASON, SUBJECT, SUBJECT_ALIASES, Caller, open_case, world

SEED = 22
ROUNDS = 40
SHAPES = (
    "{a}",
    "{a} copied the list",
    "mailto:{a}",
    "C:\\Users\\{a}\\Downloads",
    "seen on {a}.",
    "x{a}x",
    "({a})",
    '"{a}"',
    "**{a}**",
    "user {a} at 08:10",
)


def _variants(rng: random.Random, alias: str) -> Iterator[str]:
    yield alias
    yield alias.upper()
    yield alias.lower()
    yield alias.title()
    yield "".join(c.upper() if rng.random() < 0.5 else c.lower() for c in alias)
    yield alias.replace(" ", "  ")
    yield alias.replace(" ", "\n")


def _texts(rng: random.Random, rounds: int = ROUNDS) -> list[str]:
    found: list[str] = []
    for _ in range(rounds):
        parts = []
        for alias in rng.sample(SUBJECT_ALIASES, k=rng.randint(1, len(SUBJECT_ALIASES))):
            variant = rng.choice(list(_variants(rng, alias)))
            parts.append(rng.choice(SHAPES).format(a=variant))
        found.append(" ".join(parts))
    return found


def _leaks(text: str) -> list[str]:
    folded = " ".join(text.casefold().split())
    return [a for a in SUBJECT_ALIASES if " ".join(a.casefold().split()) in folded]


def test_the_serializer_alone_replaces_every_alias_in_every_shape() -> None:
    pseudonym = SubjectPseudonym(id="psn-3f9a1c7e5b2d4068", label="Subject A")
    subject = Subject(
        entity_id=SUBJECT,
        aliases=frozenset(
            entity_names(
                SUBJECT,
                "Demo Employee C (u10227)",
                {"mail": "u10227@privatbank.example", "sAMAccountName": "u10227"},
            )
        ),
        devices=(
            (DEVICE, frozenset({"LAPTOP-ZH-0322", "laptop-zh-0322.corp.privatbank.example"})),
        ),
    )
    serializer = Pseudonymiser.build(pseudonym, subject)
    rng = random.Random(SEED)  # noqa: S311 - reproducible test data, not a secret
    for text in _texts(rng, 400):
        assert _leaks(serializer.text(text)) == [], text
        nested: JsonValue = {text: [text, {"k": text}], "n": 1}
        assert _leaks(str(serializer.json(nested))) == []
    assert serializer.ref(SUBJECT) == pseudonym.id
    assert serializer.ref(DEVICE) == f"{pseudonym.id}/device-1"
    assert serializer.ref("ip:203.0.113.47") == "ip:203.0.113.47"


async def _plant(session: AsyncSession, case_id: str, texts: list[str]) -> None:
    """Raw texts with every alias, straight into the database (the read-time pass)."""
    async with system_writes(session):
        for index, text in enumerate(texts[:10]):
            entry_id = uuid.uuid4()
            session.add(
                ActivityEntry(
                    id=entry_id,
                    ticket_id=case_id,
                    kind=ActivityKind.COMMENT,
                    actor_id="pfrei",
                    text_md=text,
                    entity_ref=SUBJECT if index % 2 else DEVICE,
                    classification=Classification.CID,
                    created_at=datetime(2026, 11, 2, tzinfo=UTC),
                )
            )
            await session.flush()
            content = bytes.fromhex("89504e470d0a1a0a")
            session.add(
                CommentAttachment(
                    ticket_id=case_id,
                    entry_id=entry_id,
                    file_name=f"u10227-LAPTOP-ZH-0322-{index}.png",
                    media_type=AttachmentMediaType.PNG,
                    kind=AttachmentKind.IMAGE,
                    size_bytes=len(content),
                    sha256=hashlib.sha256(content).hexdigest(),
                    width=1,
                    height=1,
                    scan_status=AttachmentScanStatus.NOT_NEEDED,
                    content=content,
                    created_by="pfrei",
                )
            )
        session.add(
            Signal(
                id=uuid.uuid4(),
                source_id="dlp-gateway",
                external_id="dlp-pseudonym-0001",
                kind=SignalKind.ALERT,
                severity=SignalSeverity.HIGH,
                title=texts[0][:300],
                observed_at=datetime(2026, 11, 1, tzinfo=UTC),
                received_at=datetime(2026, 11, 1, tzinfo=UTC),
                entity_refs=[SUBJECT, DEVICE, "ip:203.0.113.47"],
                ticket_id=case_id,
                disposition=SignalDisposition.CORRELATED,
                classification=Classification.CONFIDENTIAL,
            )
        )
        session.add(
            ContextSection(
                ticket_id=case_id,
                kind=ContextSectionKind.IDENTITY_RISK,
                status=ContextStatus.OK,
                source="entra-id",
                data={"user": texts[1], "devices": texts[2:5], texts[5]: {"upn": texts[6]}},
            )
        )


async def test_no_case_answer_names_the_subject_to_a_reader_without_a_reveal(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """AN-025: the case's request lists (reveals, collections, extensions) carry their reasons;
    each answer of the case lists them, searched like every other text. The case is read by
    the owning team, a team member and the auditor."""
    rng = random.Random(SEED)  # noqa: S311 - reproducible test data, not a secret
    texts = _texts(rng)
    with world():
        opened = await open_case(client, caller, description="\n\n".join(texts[:8]))
        assert opened.status_code == 201, opened.text
        case_id = opened.json()["ticketId"]
        answers = [opened]
        for text in texts[8:16]:
            answers.append(
                await client.post(f"/insider-cases/{case_id}/comments", json={"textMd": text})
            )
        line = " ".join(texts[16].split())[:1900]
        answers.append(
            await client.post(
                f"/insider-cases/{case_id}/reveals",
                json={"reason": f"{REASON} {line}", "readers": []},
            )
        )
        answers.append(
            await client.post(
                f"/insider-cases/{case_id}/collections",
                json={
                    "sources": ["exchange-mailbox"],
                    "windowStart": "2026-09-01T00:00:00Z",
                    "windowEnd": "2026-11-01T00:00:00Z",
                    "reason": f"{REASON} {' '.join(texts[17].split())[:1800]}",
                },
            )
        )
        answers.append(
            await client.post(
                f"/insider-cases/{case_id}/extensions",
                json={"days": 30, "reason": f"{REASON} {' '.join(texts[18].split())[:1800]}"},
            )
        )
        assert [a.status_code for a in answers[-3:]] == [201, 201, 201], answers[-1].text
        await _plant(session, case_id, texts[20:])
        for who in ("pfrei", "irt2", "aweber", "rkeller"):
            caller.use(who)
            for path in ("", "/stub", "/activity?limit=200", "/evidence", "/subject"):
                answers.append(await client.get(f"/insider-cases/{case_id}{path}"))
        served = [a for a in answers if a.status_code < 300]
        assert len(served) >= 20, [a.status_code for a in answers]
        for answer in answers:
            assert _leaks(answer.text) == [], (answer.request.url, answer.text[:300])
        listed = [
            a.json()
            for a in answers
            if a.status_code == 200 and a.request.url.path == f"/api/v1/insider-cases/{case_id}"
        ]
        assert len(listed) == 3, len(listed)
        for case in listed:
            requests = (case["reveals"], case["collections"], case["extensions"])
            assert [len(r) for r in requests] == [1, 1, 1], case["ticketId"]
        caller.use("pfrei")
        evidence = (await client.get(f"/insider-cases/{case_id}/evidence")).json()
        assert evidence["signals"][0]["entityRefs"] == [
            opened.json()["pseudonym"]["id"],
            f"{opened.json()['pseudonym']['id']}/device-1",
            "ip:203.0.113.47",
        ]
