"""Shared fixtures: the shipped catalog, a writable copy of it and the SEC-INC-48213 facts."""

import shutil
import sys
from datetime import datetime
from pathlib import Path

import pytest
from pydantic import TypeAdapter

from vibesoar_compliance import DEFAULT_DATA_DIR, Catalog, MeasureFact, TicketFacts, load_catalog
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.entities import Edge, Entity
from vibesoar_contracts.enums import ActionRunStatus, Classification, Priority, TicketType

FOLDER_OF_COMPLIANCE_HELPERS = Path(__file__).parent
"""Where the domain tests import ``compliance_helpers`` from."""
sys.path.append(str(FOLDER_OF_COMPLIANCE_HELPERS))

DEMO_FILE = Path(__file__).parent / "data" / "sec-inc-48213.json"
_JSON: TypeAdapter[dict[str, JsonValue]] = TypeAdapter(dict[str, JsonValue])


def demo_document() -> dict[str, JsonValue]:
    return _JSON.validate_json(DEMO_FILE.read_text(encoding="utf-8"))


def _text(value: JsonValue) -> str:
    assert isinstance(value, str)
    return value


def facts_from(document: dict[str, JsonValue]) -> TicketFacts:
    ticket = document["ticket"]
    assert isinstance(ticket, dict)
    context = document["context"]
    assert isinstance(context, dict)
    measures = document["measures"]
    assert isinstance(measures, list)
    entities = document["entities"]
    edges = document["edges"]
    assert isinstance(entities, list)
    assert isinstance(edges, list)
    parsed_measures = []
    for item in measures:
        assert isinstance(item, dict)
        targets = item["targets"]
        assert isinstance(targets, list)
        finished = item["finishedAt"]
        parsed_measures.append(
            MeasureFact(
                action_id=_text(item["actionId"]),
                status=ActionRunStatus(_text(item["status"])),
                targets=[_text(t) for t in targets],
                finished_at=None if finished is None else datetime.fromisoformat(_text(finished)),
            )
        )
    sections: dict[str, dict[str, JsonValue]] = {}
    for kind, data in context.items():
        assert isinstance(data, dict)
        sections[kind] = data
    return TicketFacts(
        ticket_id=_text(ticket["id"]),
        ticket_type=TicketType(_text(ticket["type"])),
        state=_text(ticket["state"]),
        priority=Priority(_text(ticket["priority"])),
        classification=Classification(_text(ticket["classification"])),
        title=_text(ticket["title"]),
        created_at=datetime.fromisoformat(_text(ticket["createdAt"])),
        discovered_at=datetime.fromisoformat(_text(ticket["discoveredAt"])),
        entities=[Entity.model_validate(e) for e in entities],
        edges=[Edge.model_validate(e) for e in edges],
        context=sections,
        measures=parsed_measures,
    )


@pytest.fixture(scope="session")
def catalog() -> Catalog:
    return load_catalog()


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    """A writable copy of the shipped data."""
    target = tmp_path / "data"
    shutil.copytree(DEFAULT_DATA_DIR, target)
    return target


@pytest.fixture
def facts() -> TicketFacts:
    return facts_from(demo_document())
