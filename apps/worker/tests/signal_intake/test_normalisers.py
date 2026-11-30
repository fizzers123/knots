"""Normalisers against the simulated products: every item is emitted, ignored or
rejected with a reason and field names; nothing raises; titles are plain text."""

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connectors_mock.sources import GENERATED, build_sources
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.normalisers import SignalRecord, Status, plain_text
from vibesoar_worker.signals.normalisers.base import device_ref, domain_ref, ip_ref, user_ref

DAY = datetime(2026, 10, 28, tzinfo=UTC)


@pytest.mark.parametrize("source_id", [s.id for s in GENERATED])
def test_a_day_of_items_normalises(source_id: str) -> None:
    source = build_sources().get(source_id)
    events = list(source.published_between(DAY, DAY + timedelta(days=1)))
    assert len(events) > 20
    normaliser = normalisers.normaliser_for(source_id)
    assert normaliser is not None
    outcomes = normaliser.normalise(events)
    assert [o.event_id for o in outcomes] == [e.id for e in events]
    emitted = [o for o in outcomes if o.status is Status.EMITTED]
    rejected = [o for o in outcomes if o.status is Status.REJECTED]
    assert len(emitted) >= 0.95 * len(events)
    assert len(rejected) <= 0.05 * len(events)
    for outcome in emitted:
        record = SignalRecord.model_validate(outcome.record)
        assert record.title == plain_text(record.title)
    for outcome in rejected:
        assert outcome.reason
        assert outcome.record is None


def test_every_source_has_a_normaliser() -> None:
    assert normalisers.sources() == sorted(build_sources().ids())


def _event(kind: str, payload: Mapping[str, object]) -> ConnectorEvent:
    return ConnectorEvent.model_validate(
        {"id": "e-1", "kind": kind, "occurredAt": DAY.isoformat(), "payload": payload}
    )


def test_sentinel_entities_that_are_not_json_are_rejected() -> None:
    normaliser = normalisers.normaliser_for("sentinel")
    assert normaliser is not None
    payload = {
        "SystemAlertId": "a-1",
        "AlertName": "Test",
        "AlertSeverity": "Low",
        "StartTime": DAY.isoformat(),
        "Entities": '[{"Type": "account", "Name": ',
    }
    [outcome] = normaliser.normalise([_event("alert", payload)])
    assert (outcome.status, outcome.reason, outcome.fields) == (
        Status.REJECTED,
        "schema",
        ("Entities",),
    )


def test_rejections_name_fields_never_values() -> None:
    normaliser = normalisers.normaliser_for("defender-xdr")
    assert normaliser is not None
    sensitive = "Client Example Muster IBAN CH00 0000"
    [outcome] = normaliser.normalise(
        [_event("alert", {"id": "da1", "title": sensitive, "severity": "loud"})]
    )
    assert outcome.status is Status.REJECTED
    assert "severity" in outcome.fields
    assert sensitive not in repr(outcome)


def test_other_event_kinds_are_ignored_not_rejected() -> None:
    normaliser = normalisers.normaliser_for("defender-xdr")
    assert normaliser is not None
    [outcome] = normaliser.normalise([_event("machine_action", {"anything": 1})])
    assert outcome.status is Status.IGNORED


def test_titles_lose_control_and_bidi_characters() -> None:
    assert plain_text("Reported mail:‮gnp.exe‬\n\tInvoice\x00 ") == ("Reported mail:gnp.exe Invoice")
    assert len(plain_text("x" * 1000)) == 300


def test_reported_subject_cannot_inject_markup_into_the_record() -> None:
    """The title is plain text on one line; markdown writers escape it again
    (``detection.store.escape``)."""
    normaliser = normalisers.normaliser_for("report-phishing")
    assert normaliser is not None
    payload = {
        "messageId": "<m1@phish.example>",
        "reportedBy": "jmeier@privatbank.example",
        "reportedAt": DAY.isoformat(),
        "original": {"from": "x@phish.example", "subject": "[click](javascript:alert(1))\r\n# h"},
        "verdictHint": "phish",
    }
    [outcome] = normaliser.normalise([_event("reported_mail", payload)])
    assert outcome.record is not None
    record = SignalRecord.model_validate(outcome.record)
    assert "\n" not in record.title
    assert record.entity_refs == ["user:jmeier", "mail:m1@phish.example", "domain:phish.example"]
    assert record.external_id.startswith("rpt-")


@pytest.mark.parametrize(
    ("helper", "value", "expected"),
    [
        (user_ref, "PRIVATBANK\\JMeier", "user:jmeier"),
        (user_ref, "jmeier@privatbank.example", "user:jmeier"),
        (user_ref, "jmeier@corp.privatbank.example", "user:jmeier"),
        (user_ref, "jmeier@client-mail.example", "user:jmeier@client-mail.example"),
        (user_ref, "OTHERCO\\jmeier", "user:jmeier@otherco"),
        pytest.param(user_ref, "jmeier", None, id="a-bare-name-is-unverified"),
        (user_ref, "a b@x.example", None),
        (device_ref, "LAPTOP-ZH-0412.corp.privatbank.example", "device:laptop-zh-0412"),
        (device_ref, "../etc", None),
        (ip_ref, "203.0.113.47", "ip:203.0.113.47"),
        (ip_ref, "203.0.113.470", None),
        (domain_ref, "billing@Invoices-Portal.example", "domain:invoices-portal.example"),
        (domain_ref, "not a domain", None),
    ],
)
def test_entity_helpers_only_return_valid_ids(
    helper: object, value: str, expected: str | None
) -> None:
    assert callable(helper)
    assert helper(value) == expected


def test_one_hostile_item_never_breaks_the_batch() -> None:
    normaliser = normalisers.normaliser_for("sentinel")
    assert normaliser is not None
    good = {
        "SystemAlertId": "a-2",
        "AlertName": "Test",
        "AlertSeverity": "Low",
        "StartTime": DAY.isoformat(),
    }
    deep = {**good, "SystemAlertId": "a-3", "Entities": "[" * 16_000 + "]" * 16_000}
    outcomes = normaliser.normalise([_event("alert", deep), _event("alert", good)])
    assert [o.status for o in outcomes] == [Status.REJECTED, Status.EMITTED]
    assert outcomes[0].reason in {"schema", "normaliser_error"}
