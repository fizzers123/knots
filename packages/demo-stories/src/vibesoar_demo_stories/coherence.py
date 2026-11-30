"""Checks that keep the catalog coherent and fictional (LV-011).

- **Coherence:** every device a story names is a host of the CMDB, every user resolves
  in the directory once the story (and what it requires) is planted, every actor is a demo
  person, and every story produces at least one signal (its own, or one of a story it
  requires, for tasks opened from another case).
- **Fictional:** every value is invented: documentation IP ranges, ``.example`` domains
  and mail addresses, documentation MAC addresses, and only the demo cast (the seed's
  people, the CMDB's service owners, anonymous staff logins ``u10001`` to ``u10400`` and
  two technical accounts).

Problems are returned as text naming the story and the field, never raised one by one, so
a test shows them all at once.
"""

import ipaddress
import re
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime

from vibesoar_connectors_mock import build_suite
from vibesoar_connectors_mock.servicenow_cmdb import OWNERS
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.base import JsonValue
from vibesoar_demo_stories.model import (
    DlpEvent,
    EndpointAlertEvent,
    EndpointEvent,
    EntraRiskEvent,
    FortiLogEvent,
    IsolationEvent,
    ReportedMailEvent,
    ScenarioEvent,
    SentinelAlertEvent,
    SignInEvent,
    Story,
    TrafficEvent,
    XdrAlertEvent,
)
from vibesoar_demo_stories.plant import plant

_DATA_PROTECTION_OFFICERS: dict[str, str] = {
    "nmarti": "N. Marti",
    "abrunold": "A. Brunold",
    "lschmit": "L. Schmit",
    "pwagner": "P. Wagner",
}
"""AN-015 (ADR 0028 PD9): the DPOs of both controllers and their deputies."""

_HR_AND_LEGAL: dict[str, str] = {
    "hbaer": "H. Baer",
    "ylang": "Y. Lang",
    "mkessler": "M. Kessler",
}
"""AN-026 (ADR 0029 IR3): HR and Legal."""

_INSIDER_RISK_INVESTIGATOR: dict[str, str] = {"esutter": "E. Sutter"}
"""AN-047 (ADR 0029 IR3): the cid-cleared investigator of Insider Risk."""

DEMO_PEOPLE: dict[str, str] = {
    "ulehmann": "U. Lehmann",
    "rkeller": "R. Keller",
    "avogel": "A. Vogel",
    "msteiner": "M. Steiner",
    "rhuber": "R. Huber",
    "auditor1": "Internal Auditor",
    "admin1": "Platform Admin",
    "pfrei": "P. Frei",
    "kzimmermann": "K. Zimmermann",
    "admin2": "Second Platform Admin",
    "droth": "Daniel Roth",
    "jmeier": "Jana Meier",
    "tmeyer": "Tim Meyer",
    "nammann": "Nadia Ammann",
    "sbrunner": "S. Brunner",
    "lhofer": "L. Hofer",
    "bfrei": "B. Frei",
    "rbachmann": "R. Bachmann",
    "lfischer": "L. Fischer",
    "dweber": "D. Weber",
    **_DATA_PROTECTION_OFFICERS,
    **_HR_AND_LEGAL,
    **_INSIDER_RISK_INVESTIGATOR,
    **OWNERS,
}
"""The seed's people and the CMDB's service owners (directory entries): login to display
name, as in ``vibesoar_db.seed.demo.org`` (a test keeps the two aligned)."""

REALM_LOGINS = frozenset(
    {
        "rkeller",
        "avogel",
        "msteiner",
        "rhuber",
        "auditor1",
        "admin1",
        "pfrei",
        "kzimmermann",
        "admin2",
        "jmeier",
        "tmeyer",
        "droth",
        "nammann",
        "sbrunner",
        "bfrei",
        "lhofer",
        "ulehmann",
        "nmarti",
        "abrunold",
        "lschmit",
        "pwagner",
        "hbaer",
        "ylang",
        "mkessler",
        "esutter",
    }
)
"""People who can log in to the demo realm (``infra/keycloak``): the operators."""

TECHNICAL_ACCOUNTS = frozenset({"svc-pay-integration", "da-ops-07"})
_STAFF = re.compile(r"^u1(?:0(?:00[1-9]|0[1-9][0-9]|[1-3][0-9]{2})|0400)$")
"""Anonymous staff logins ``u10001`` to ``u10400`` (the sources' generated staff)."""

DOC_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?(?![\d.])")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+)")
_URL = re.compile(r"https?://([^/\s:]+)")
_MAC = re.compile(r"\b(?:[0-9A-F]{2}:){5}[0-9A-F]{2}\b", re.IGNORECASE)
_REAL_TLD = re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:com|net|org|ch|de|eu|io|ru|cn|lu|fr|it|uk)\b")
_DOMAIN_KEYS = frozenset({"sender", "compromisedEntity"})


def known_person(login: str) -> bool:
    return login in DEMO_PEOPLE or login in TECHNICAL_ACCOUNTS or bool(_STAFF.match(login))


def strings(value: JsonValue, key: str = "") -> Iterator[tuple[str, str]]:
    """Every string in a JSON value, with the key it sits under."""
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, list):
        for item in value:
            yield from strings(item, key)
    elif isinstance(value, dict):
        for name, item in value.items():
            yield from strings(item, name)


def fictional_problems(pairs: Sequence[tuple[str, str]], where: str) -> list[str]:
    """Values that are not fictional: other IP ranges, real domains, real MACs."""
    problems: list[str] = []
    for key, text in pairs:
        for found in _IPV4.findall(text):
            try:
                address = ipaddress.ip_address(found)
            except ValueError:
                continue
            if address != ipaddress.ip_address("0.0.0.0") and not any(  # noqa: S104 - compared with, never bound
                address in network for network in DOC_NETWORKS
            ):
                problems.append(f"{where}: {key} has a non-documentation IP address")
        for domain in _EMAIL.findall(text) + _URL.findall(text):
            if not domain.lower().endswith(".example"):
                problems.append(f"{where}: {key} has a domain outside .example")
        if key in _DOMAIN_KEYS and "." in text and not text.lower().endswith(".example"):
            problems.append(f"{where}: {key} is not a .example name")
        for mac in _MAC.findall(text):
            if not mac.upper().startswith("00:00:5E:00:53:"):
                problems.append(f"{where}: {key} has a non-documentation MAC address")
        if _REAL_TLD.search(text):
            problems.append(f"{where}: {key} names a real top-level domain")
    return problems


def people_problems(story: Story) -> list[str]:
    """Logins outside the demo cast, invented names for anonymous staff, wrong names for
    demo people, and actors who cannot log in to the demo realm."""
    problems: list[str] = []
    for person in story.people:
        if not known_person(person.login):
            problems.append(f"{story.id}: {person.login} is not in the demo cast")
        elif person.login in DEMO_PEOPLE and person.display_name != DEMO_PEOPLE[person.login]:
            problems.append(f"{story.id}: {person.login} is called {DEMO_PEOPLE[person.login]}")
        elif _STAFF.match(person.login) and person.login not in person.display_name:
            problems.append(f"{story.id}: anonymous staff {person.login} keeps its login as name")
    for login in users_named(story):
        if not known_person(login):
            problems.append(f"{story.id}: {login} is not in the demo cast")
    for step in story.steps:
        for someone in (step.actor, step.assignee, step.requester):
            if someone is not None and someone not in DEMO_PEOPLE:
                problems.append(f"{story.id}: {someone} is not a demo person")
    return problems


def users_named(story: Story) -> list[str]:
    """Every login a story names in its products and signals."""
    found: list[str] = []
    for event in story.timeline:
        match event:
            case SignInEvent() | EntraRiskEvent() | DlpEvent():
                found.append(event.login)
            case XdrAlertEvent():
                found.extend(event.users)
            case SentinelAlertEvent():
                found.extend(event.accounts)
            case ReportedMailEvent():
                found.append(event.reporter)
            case FortiLogEvent() if event.user is not None:
                found.append(event.user)
            case _:
                pass
        expect = getattr(event, "expect", None)
        if expect is not None:
            found.extend(r.split(":", 1)[1] for r in expect.entity_refs if r.startswith("user:"))
    for host in story.hosts:
        for spec_user in (
            host.defender.user if host.defender else None,
            host.nac.user if host.nac else None,
        ):
            if spec_user is not None:
                found.append(spec_user)
    return list(dict.fromkeys(found))


def devices_named(story: Story) -> list[str]:
    """Every host name (CMDB spelling) a story names."""
    found: list[str] = [host.name for host in story.hosts]
    for event in story.timeline:
        match event:
            case EndpointEvent() | EndpointAlertEvent() | IsolationEvent() | DlpEvent():
                found.append(event.device)
            case XdrAlertEvent():
                found.extend(event.devices)
            case SentinelAlertEvent():
                found.extend(event.hosts)
            case TrafficEvent() | FortiLogEvent():
                found.extend(a for a in (event.src, event.dst) if not _is_ip(a))
            case _:
                pass
        expect = getattr(event, "expect", None)
        if expect is not None:
            found.extend(
                r.split(":", 1)[1].upper() for r in expect.entity_refs if r.startswith("device:")
            )
    for step in story.steps:
        if step.entity_ref is not None and step.entity_ref.startswith("device:"):
            found.append(step.entity_ref.split(":", 1)[1].upper())
    return list(dict.fromkeys(found))


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _with_requirements(story: Story, catalog: dict[str, Story]) -> list[Story]:
    ordered: list[Story] = []
    for required in story.requires:
        for item in _with_requirements(catalog[required], catalog):
            if item not in ordered:
                ordered.append(item)
    ordered.append(story)
    return ordered


def coherence_problems(stories: Sequence[Story]) -> list[str]:
    catalog = {story.id: story for story in stories}
    start = datetime(2026, 10, 30, 6, 0, tzinfo=UTC)
    problems: list[str] = []
    for story in stories:
        suite = build_suite(now=lambda: start)
        sources = build_sources(now=lambda: start, generate=False)
        chain = _with_requirements(story, catalog)
        for item in chain:
            plant(item, start, suite, sources)
        cmdb = {str(host["name"]) for host in suite.servicenow_cmdb.hosts}
        for name in devices_named(story):
            if name not in cmdb:
                problems.append(f"{story.id}: device {name} is not in the CMDB")
        directory = set(suite.active_directory.users)
        for login in users_named(story):
            if login not in directory:
                problems.append(f"{story.id}: user {login} is not in the directory")
        if not any(item.signal_events for item in chain):
            problems.append(f"{story.id}: produces no signal (nor does a story it requires)")
        if story.creation.by == "detection" and not any(
            isinstance(e, ScenarioEvent | EndpointAlertEvent) for e in story.timeline
        ):
            problems.append(f"{story.id}: detection needs a Defender for Endpoint alert")
        for actor in story.operators:
            if actor not in REALM_LOGINS and actor not in story_without_login(story):
                problems.append(f"{story.id}: {actor} cannot log in to the demo realm")
    return problems


def story_without_login(story: Story) -> list[str]:
    """Actors without a realm login that a story's notes call out for LV-020 to resolve."""
    return [actor for actor in story.operators if any(actor_note(actor, n) for n in story.notes)]


def actor_note(actor: str, note: str) -> bool:
    name = DEMO_PEOPLE.get(actor, actor)
    return name in note and "no login" in note
