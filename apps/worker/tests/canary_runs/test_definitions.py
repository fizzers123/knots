"""Canary definitions are data in the canary namespace, and PROD's normalisers turn every
one of them into ``testing`` signals: registered by the run, every entity one the
definition declares (LR-1)."""

import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from vibesoar_contracts.content_tests import CanaryStepName, ContentSubject
from vibesoar_policy.testing import SignalTrust, classify_signal
from vibesoar_worker.canary.definitions import CanaryDefinition, default_catalog, load_catalog
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.flows.automations import BUILTIN_RULES
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.normalisers import SignalRecord, Status

ROOT = Path(__file__).resolve().parents[4]
CATALOG = default_catalog()
AT = datetime(2026, 10, 31, 9, 15, tzinfo=UTC)


def test_every_shipped_flow_and_builtin_rule_has_a_canary() -> None:
    """The canaries of Silver record and Gold notebooks are in test_record_definitions.py
    (NB-037)."""
    flows = {p.name for p in (ROOT / "flows").iterdir() if (p / "flow.ipynb").exists()}
    assert {c.flow_id for c in CATALOG.canaries if c.flow_id and not c.is_record} == flows
    assert {c.automation_id for c in CATALOG.canaries if c.automation_id} == {
        r.id for r in BUILTIN_RULES
    }


EVENT_CANARIES = [c for c in CATALOG.canaries if c.source_id is not None and not c.is_record]
"""Signal canaries; a record canary's items never become signals (NB-037,
``test_record_definitions.py``)."""


@pytest.mark.parametrize("definition", EVENT_CANARIES, ids=lambda d: d.id)
def test_every_canary_event_becomes_a_testing_signal(definition: CanaryDefinition) -> None:
    """Every entity the flow names is one the definition declares explicitly. The same event
    without the run's registration is a real, flagged signal."""
    run_id = uuid.uuid4()
    events = definition.render(run_id, AT)
    assert definition.source_id is not None
    normaliser = normalisers.normaliser_for(definition.source_id)
    assert normaliser is not None
    outcomes = normaliser.normalise(events)
    assert [o.status for o in outcomes] == [Status.EMITTED] * len(events)
    registration = definition.registration(run_id)
    for outcome in outcomes:
        record = SignalRecord.model_validate(outcome.record)
        sid = str(signal_id(definition.source_id, outcome.event_id))
        assert sid in registration.signal_ids
        assert set(record.entity_refs) <= set(definition.canary_entity_ids(run_id)), definition.id
        trust = classify_signal(sid, record.entity_refs, registration)
        assert trust is SignalTrust.TESTING, definition.id
        assert classify_signal(sid, record.entity_refs, None) is (SignalTrust.CANARY_IMPERSONATION)
        assert record.kind.value in {"alert", "reported_mail", "portal_report"}
    assert definition.event_ids(run_id) == [e.id for e in events]
    assert all(e.id.startswith(f"canary-{run_id.hex[:12]}-") for e in events)


def test_tokens_are_filled_per_run() -> None:
    definition = CATALOG.for_flow("fortianalyzer")
    assert definition is not None
    [payload] = definition.render_payloads(uuid.UUID(int=7), AT)
    assert payload["alerttime"] == int(AT.timestamp())
    assert payload["alertid"] == f"canary-faz-{uuid.UUID(int=7).hex[:12]}"
    dlp = CATALOG.for_flow("dlp-gateway")
    assert dlp is not None
    assert (
        dlp.render_payloads(uuid.UUID(int=7), AT)[0]["detected_at"] == "2026-10-31 09:15:00 +0000"
    )


def test_subjects_and_flow_steps() -> None:
    xdr = CATALOG.for_subject(ContentSubject.FLOW, "defender-xdr")
    assert xdr is not None
    assert xdr.flow_steps == [CanaryStepName.SIGNAL_STORED, CanaryStepName.WORK_ITEM_CORRELATED]
    cmdb = CATALOG.for_flow("cmdb-service-context")
    assert cmdb is not None
    assert cmdb.require_flow_run
    assert cmdb.flow_steps == [CanaryStepName.CONTEXT_SECTIONS]
    rule = CATALOG.for_subject(ContentSubject.AUTOMATION, "isolate-critical-edr")
    assert rule is not None
    assert rule.subject is ContentSubject.AUTOMATION


BASE = """
canaries:
  - id: c1
    name: C1
    flowId: f1
    sourceId: defender-xdr
    events:
      - kind: alert
        entityIds: [{entity}]
        payload:
          id: canary-{{run}}
          ip: "{ip}"
          upn: "{upn}"
"""


@pytest.mark.parametrize(
    ("entity", "ip", "upn"),
    [
        ("device:canary-a", "203.0.113.5", "canary-a@privatbank.example"),
        ("device:canary-a", "198.51.100.250", "someone@bank.example"),
        ("device:laptop-zh-0412", "198.51.100.250", "canary-a@privatbank.example"),
        ("ip:198.51.100.249", "198.51.100.250", "canary-a@privatbank.example"),
    ],
)
def test_a_definition_outside_the_namespace_is_refused(entity: str, ip: str, upn: str) -> None:
    """The message names what kind of value, never the value."""
    with pytest.raises(ValidationError) as error:
        load_catalog(BASE.format(entity=entity, ip=ip, upn=upn))
    assert "outside the canary namespace" in str(error.value)
    assert ip not in str(error.value).replace("198.51.100.250", "")


def test_a_valid_definition_loads_and_subjects_are_unique() -> None:
    text = BASE.format(
        entity="device:canary-a", ip="198.51.100.250", upn="canary-a@privatbank.example"
    )
    assert load_catalog(text).for_flow("f1") is not None
    doubled = text + text.split("canaries:\n", 1)[1].replace("id: c1", "id: c2")
    with pytest.raises(ValidationError):
        load_catalog(doubled)


def test_an_automation_canary_checks_its_own_rule() -> None:
    text = """
canaries:
  - id: a1
    name: A1
    automationId: isolate-critical-edr
    sourceId: defender-xdr
    events:
      - kind: alert
        payload: {id: canary-x}
"""
    with pytest.raises(ValidationError):
        load_catalog(text)
