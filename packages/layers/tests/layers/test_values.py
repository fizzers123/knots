"""Pure values: canonical JSON, hashes, items, ceilings, settings, export, backend types."""

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_connectors_mock.sources import SOURCES
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import (
    BROKER_STEPS,
    BronzeOutcome,
    BronzeStep,
    LayerBackendCapability,
    PayloadDropped,
)
from vibesoar_layers import ceilings
from vibesoar_layers.backend import BackendCapability, BronzeRow, Reconciliation, Window
from vibesoar_layers.bronze import BronzeItem, canonical, payload_sha256, root_hash
from vibesoar_layers.export import (
    EXPORT_FIELDS,
    DecidedOutcome,
    ExportRefused,
    ExportState,
    allowed,
    export_row,
    export_state,
    ndjson_line,
    outcome_deadline,
    with_outcome,
)
from vibesoar_layers.settings import BronzeSettings, BronzeSettingsError, load_settings
from vibesoar_policy.classification import rank

from .conftest import MARKERS, item, payload

NOW = datetime(2026, 10, 28, 9, 17, tzinfo=UTC)


def no_markers(text: str) -> None:
    assert not [m for m in MARKERS if m in text]


def test_canonical_is_utf8_with_sorted_keys_and_no_whitespace() -> None:
    data = canonical({"b": 1, "a": {"y": [1, 2.5, None], "x": "Zoë"}, "c": True})
    assert data == '{"a":{"x":"Zoë","y":[1,2.5,null]},"b":1,"c":true}'.encode()
    assert payload_sha256({"c": True, "b": 1}) == hashlib.sha256(b'{"b":1,"c":true}').hexdigest()
    assert json.loads(data) == {"b": 1, "a": {"y": [1, 2.5, None], "x": "Zoë"}, "c": True}


def test_canonical_does_not_depend_on_key_order() -> None:
    assert canonical(payload()) == canonical(dict(reversed(list(payload().items()))))


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), "\ud800"])
def test_canonical_refuses_what_json_cannot_carry(bad: float | str) -> None:
    with pytest.raises(ValueError, match=r"JSON|UTF-8") as error:
        canonical({"MARKER-PAYLOAD": bad})
    no_markers(str(error.value))


def test_root_hash_is_ordered_by_id_and_hashes_the_empty_hour() -> None:
    a, b = uuid.UUID(int=1), uuid.UUID(int=2)
    pairs = [(b, "b" * 64), (a, "a" * 64)]
    expected = hashlib.sha256(f"{a}:{'a' * 64}\n{b}:{'b' * 64}\n".encode()).hexdigest()
    assert root_hash(pairs) == root_hash(reversed(pairs)) == expected
    assert root_hash([]) == hashlib.sha256(b"").hexdigest()
    assert root_hash([(str(a).upper(), "a" * 64)]) == root_hash([(a, "a" * 64)])


def test_an_item_checks_its_invariants_without_naming_a_value() -> None:
    cases: list[tuple[BronzeOutcome, str | None]] = [
        (BronzeOutcome.REJECTED, None),
        (BronzeOutcome.EMITTED, "schema"),
        (BronzeOutcome.REJECTED, "oversize"),
        (BronzeOutcome.REJECTED, "MARKER-PAYLOAD"),
    ]
    for outcome, reason in cases:
        with pytest.raises(ValueError, match="reason") as error:
            item("defender-xdr", outcome=outcome, reason=reason)
        no_markers(str(error.value))
    base = item("defender-xdr")
    with pytest.raises(ValueError, match="flow"):
        BronzeItem(
            id=base.id,
            source_id=base.source_id,
            event_kind="alert",
            occurred_at=NOW,
            received_at=NOW,
            outcome=BronzeOutcome.EMITTED,
            step=BronzeStep.FLOW,
            transport_id="MARKER-TRANSPORT-1",
            payload=payload(),
        )
    with pytest.raises(ValueError, match="aware"):
        BronzeItem(
            id=base.id,
            source_id=base.source_id,
            event_kind="alert",
            occurred_at=NOW.replace(tzinfo=None),
            received_at=NOW,
            outcome=BronzeOutcome.EMITTED,
            step=BronzeStep.BUILTIN,
            transport_id="MARKER-TRANSPORT-1",
            payload=payload(),
        )


def test_reprs_never_show_the_payload_the_entities_or_the_transport_id() -> None:
    value = item("defender-xdr")
    no_markers(repr(value))
    row = BronzeRow(
        id=value.id,
        received_at=NOW,
        source_id="defender-xdr",
        event_kind="alert",
        occurred_at=NOW,
        payload_bytes=3,
        payload_sha256="a" * 64,
        classification=Classification.CONFIDENTIAL,
        outcome=BronzeOutcome.EMITTED,
        step=BronzeStep.BUILTIN,
        transport_id="MARKER-TRANSPORT-1",
        entity_ids=("user:marker.person@corp.example",),
        payload='{"a":"MARKER-PAYLOAD"}',
    )
    no_markers(repr(row))


def test_the_declared_ceilings_and_the_undeclared_default() -> None:
    assert ceilings.ceiling("dlp-gateway") is Classification.CID
    assert ceilings.ceiling("report-phishing") is Classification.CID
    for source_id in (
        "sentinel",
        "defender-xdr",
        "defender-office",
        "entra-id-protection",
        "fortianalyzer",
    ):
        assert ceilings.ceiling(source_id) is Classification.CONFIDENTIAL
    assert ceilings.ceiling("defender-endpoint") is Classification.CID
    assert ceilings.ceiling("unknown-source") is Classification.CID
    assert not ceilings.recorded("portal")
    assert ceilings.recorded("defender-xdr")


def test_every_catalog_source_has_a_ceiling_at_or_above_its_floor() -> None:
    for spec in SOURCES:
        if spec.id in ceilings.EXCLUDED_SOURCES:
            continue
        assert spec.id in ceilings.CEILINGS, spec.id
        assert rank(ceilings.ceiling(spec.id)) >= rank(spec.min_classification), spec.id


def test_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("ENABLED", "RETENTION_DAYS", "MAX_BYTES_PER_SOURCE_DAY"):
        monkeypatch.delenv(f"VIBESOAR_BRONZE_{name}", raising=False)
    settings = load_settings()
    assert settings.enabled is True
    assert settings.retention_days == 14
    assert settings.max_bytes_per_source_day == 2 * 1024**3
    retention = settings.retention()
    assert (retention.unlinked_days, retention.testing_days) == (14, 2)


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("RETENTION_DAYS", "0"),
        ("RETENTION_DAYS", "91"),
        ("MAX_BYTES_PER_SOURCE_DAY", "1000"),
        ("MAX_BYTES_PER_SOURCE_DAY", str(65 * 1024**3)),
    ],
)
def test_settings_outside_their_bounds_are_refused_at_start(
    monkeypatch: pytest.MonkeyPatch, variable: str, value: str
) -> None:
    monkeypatch.setenv(f"VIBESOAR_BRONZE_{variable}", value)
    with pytest.raises(BronzeSettingsError) as error:
        load_settings()
    assert error.value.variables == [f"VIBESOAR_BRONZE_{variable}"]
    assert value not in str(error.value)


def test_settings_within_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_BRONZE_RETENTION_DAYS", "90")
    monkeypatch.setenv("VIBESOAR_BRONZE_ENABLED", "false")
    settings = BronzeSettings()
    assert (settings.retention_days, settings.enabled) == (90, False)


def test_backends_have_no_flow_execute_capability() -> None:
    assert BackendCapability is LayerBackendCapability
    assert {c.value for c in BackendCapability} == {"bronze_copy", "bronze_read", "silver_history"}


def test_a_window_is_aware_and_positive() -> None:
    Window(NOW, NOW + timedelta(seconds=1))
    with pytest.raises(ValueError, match="after"):
        Window(NOW, NOW)
    with pytest.raises(ValueError, match="aware"):
        Window(NOW.replace(tzinfo=None), NOW + timedelta(hours=1))


def test_a_reconciliation_matches_only_a_seal() -> None:
    hour = NOW.replace(minute=0)
    assert Reconciliation("x", "s", hour, 2, "r" * 64, 2, "r" * 64).matches
    assert not Reconciliation("x", "s", hour, 2, "r" * 64, 3, "r" * 64).matches
    assert not Reconciliation("x", "s", hour, 2, "r" * 64, 2, "q" * 64).matches
    assert not Reconciliation("x", "s", hour, None, None, 0, root_hash([])).matches


ADR_EXPORT_SCHEMA = (
    "id",
    "source_id",
    "connector_version",
    "request_name",
    "event_kind",
    "occurred_at",
    "received_at",
    "received_date",
    "entity_ids",
    "payload",
    "payload_sha256",
    "classification",
    "testing",
    "outcome",
    "reason",
    "flow_id",
    "flow_version",
    "seal_hour",
)


def _row(
    classification: Classification,
    *,
    event_kind: str = "alert",
    dropped: bool = False,
    step: BronzeStep = BronzeStep.BUILTIN,
    reason: str | None = None,
) -> BronzeRow:
    data = canonical(payload())
    return BronzeRow(
        id=uuid.uuid4(),
        received_at=NOW,
        source_id="defender-xdr",
        event_kind=event_kind,
        occurred_at=NOW - timedelta(minutes=1),
        payload_bytes=len(data),
        payload_sha256=hashlib.sha256(data).hexdigest(),
        classification=classification,
        outcome=None if step in BROKER_STEPS else BronzeOutcome.EMITTED,
        step=step,
        reason=reason,
        transport_id="MARKER-TRANSPORT-1",
        entity_ids=("user:marker.person@corp.example",),
        payload=None if dropped else data.decode(),
        payload_dropped=PayloadDropped.BUDGET if dropped else None,
        connector_version=2,
        request_name="alerts",
    )


def test_the_export_schema_is_exactly_the_adr_columns() -> None:
    assert EXPORT_FIELDS == ADR_EXPORT_SCHEMA
    exported = export_row(_row(Classification.CONFIDENTIAL))
    assert tuple(exported.model_dump()) == ADR_EXPORT_SCHEMA
    assert exported.received_date == NOW.date()
    assert exported.seal_hour == NOW.replace(minute=0)
    line = ndjson_line(exported)
    assert line.endswith(b"\n")
    assert b"transport_id" not in line
    assert b"payload_dropped" not in line
    assert list(json.loads(line)) == sorted(ADR_EXPORT_SCHEMA)


def test_cid_never_leaves_and_a_cap_above_confidential_is_refused() -> None:
    with pytest.raises(ExportRefused) as error:
        export_row(_row(Classification.CID))
    assert error.value.code == "classification_cap"
    no_markers(str(error.value))
    with pytest.raises(ExportRefused) as error:
        export_row(_row(Classification.INTERNAL), cap=Classification.CID)
    assert error.value.code == "cap_too_high"
    with pytest.raises(ExportRefused, match="classification_cap"):
        export_row(_row(Classification.CONFIDENTIAL), cap=Classification.INTERNAL)
    assert export_row(_row(Classification.INTERNAL), cap=Classification.INTERNAL)
    assert allowed(Classification.CONFIDENTIAL)
    assert not allowed(Classification.CID)
    assert not allowed(Classification.INTERNAL, Classification.CID)


def test_a_dropped_payload_is_exported_as_null() -> None:
    assert export_row(_row(Classification.CONFIDENTIAL, dropped=True)).payload is None


def test_an_invalid_row_is_refused_without_quoting_it() -> None:
    with pytest.raises(ExportRefused) as error:
        export_row(_row(Classification.CONFIDENTIAL, event_kind="MARKER-PAYLOAD" * 10))
    assert error.value.code == "export_schema"
    no_markers(str(error.value))
    assert error.value.__cause__ is None


DECIDED = DecidedOutcome(
    outcome=BronzeOutcome.REJECTED,
    step=BronzeStep.FLOW,
    decided_at=NOW + timedelta(seconds=2),
    reason="missing_title",
    flow_id="defender-xdr",
    flow_version=3,
)


def test_a_broker_seal_without_its_outcome_is_refused() -> None:
    for step in BROKER_STEPS:
        with pytest.raises(ExportRefused) as error:
            export_row(_row(Classification.CONFIDENTIAL, step=step))
        assert error.value.code == "export_schema"


def test_an_intake_seal_is_exported_with_the_outcome_the_intake_recorded() -> None:
    sealed = _row(Classification.CONFIDENTIAL, step=BronzeStep.INTAKE)
    assert export_state(sealed, DECIDED, NOW) is ExportState.READY
    exported = export_row(with_outcome(sealed, DECIDED))
    assert (exported.outcome, exported.reason) == (BronzeOutcome.REJECTED, "missing_title")
    assert (exported.flow_id, exported.flow_version) == ("defender-xdr", 3)
    assert exported.payload_sha256 == sealed.payload_sha256
    assert exported.connector_version == 2
    with pytest.raises(ValueError, match="intake seal"):
        with_outcome(_row(Classification.CONFIDENTIAL), DECIDED)
    with pytest.raises(ValueError, match="intake seal"):
        with_outcome(_row(Classification.CONFIDENTIAL, step=BronzeStep.REQUEST), DECIDED)


def test_an_intake_seal_waits_for_its_outcome_until_the_end_of_its_day() -> None:
    sealed = _row(Classification.CONFIDENTIAL, step=BronzeStep.INTAKE)
    deadline = outcome_deadline(NOW)
    assert deadline == datetime(2026, 10, 29, 1, 0, tzinfo=UTC)
    assert export_state(sealed, None, NOW) is ExportState.WAITING
    assert export_state(sealed, None, deadline) is ExportState.WAITING
    assert export_state(sealed, None, deadline + timedelta(seconds=1)) is ExportState.NEVER
    late = DecidedOutcome(BronzeOutcome.EMITTED, BronzeStep.BUILTIN, deadline + timedelta(1))
    assert export_state(sealed, late, deadline + timedelta(days=2)) is ExportState.NEVER


def test_request_and_shadow_seals_and_transport_rejects_never_leave() -> None:
    for step in (BronzeStep.REQUEST, BronzeStep.SHADOW):
        assert export_state(_row(Classification.CONFIDENTIAL, step=step), None, NOW) is (
            ExportState.NEVER
        )
    reject = _row(Classification.CONFIDENTIAL, step=BronzeStep.INTAKE, reason="oversize")
    assert export_state(reject, None, NOW) is ExportState.NEVER
    assert export_state(_row(Classification.CONFIDENTIAL), None, NOW) is ExportState.READY
