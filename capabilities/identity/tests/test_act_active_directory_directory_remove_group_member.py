"""The test of `act-active-directory-directory-remove-group-member.ipynb` (NB-050): the
notebook declares today's `action` request of `active-directory` and nothing else, so KNOTS
runs `directory.remove_group_member` declaratively; its cells, the script form of the same
action, send `action` once in a real run, nothing in a dry run, and are refused before
sending in a `testing` run. Synthetic data only."""

import json
from pathlib import Path
from typing import Final

import pytest
from knots import Json
from knots.connector.testing import ReplayRefused
from knots.testing import ActReplay

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "act-active-directory-directory-remove-group-member.ipynb"
PARAMS: Final[dict[str, Json]] = {
    "userId": "jmeier",
    "groupId": "gg-fs-zh01-finance-rw",
    "requestTicketId": "ACC-MVR-31880",
}
TARGETS: Final = ["user:jmeier", "group:gg-fs-zh01-finance-rw"]
"""The kind's targets of ``PARAMS`` (its ``targets()``): the write budget of a run."""
REQUEST: Final[dict[str, Json]] = {
    "effect": "write",
    "method": "POST",
    "path": "/actions/{{ action.id | segment }}",
    "body": {"parameters": "{{ params | json }}", "parametersType": "{{ action.paramsType }}"},
    "dryRun": {"native": "/dryRun"},
    "idempotency": {"header": "Idempotency-Key"},
    "response": {"model": "execution_result"},
}
ANSWER: Final[dict[str, Json]] = {
    "dryRun": False,
    "targets": [],
    "message": "Synthetic NB-050 answer",
}


def test_it_declares_todays_request_and_nothing_else() -> None:
    knots = json.loads(NOTEBOOK.read_text(encoding="utf-8"))["metadata"]["knots"]
    assert knots["kind"] == "act"
    assert knots["source"] == "active-directory"
    assert knots["action"] == "directory.remove_group_member"
    assert knots["requests"] == {"action": REQUEST}


def test_a_run_sends_the_request_once() -> None:
    replay = ActReplay.load(NOTEBOOK).answer("action", ANSWER)
    result = replay.run(PARAMS, targets=TARGETS)
    assert [(call.name, dict(call.params)) for call in replay.calls] == [("action", {})]
    assert result.dry_run is False
    assert result.targets == []
    assert result.message is None
    assert result.data == {"dryRun": False, "requests": 1}


def test_a_dry_run_sends_nothing() -> None:
    replay = ActReplay.load(NOTEBOOK)
    result = replay.run(PARAMS, dry_run=True, targets=TARGETS)
    assert replay.calls == []
    assert result.dry_run is True
    assert result.data == {"dryRun": True, "requests": 0}


def test_a_testing_run_is_refused_before_sending() -> None:
    replay = ActReplay.load(NOTEBOOK).answer("action", ANSWER)
    with pytest.raises(ReplayRefused, match="testing_dry_run_only"):
        replay.run(PARAMS, testing=True, targets=TARGETS)
    assert replay.calls == []
