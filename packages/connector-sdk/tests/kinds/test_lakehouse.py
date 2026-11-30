"""The lakehouse query kinds (LY-032): a hunt row is entity ids, times and one count, and
nothing else; a peer baseline is counts per metric; the params are typed and bounded."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from vibesoar_connector_sdk.kinds import QUERY_KINDS, query_kind
from vibesoar_connector_sdk.kinds.lakehouse import (
    HuntQuery,
    HuntRecord,
    HuntRowError,
    PeerBaseline,
    PeerBaselineQuery,
    hunt_row,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.lakehouse_hunts import LakehouseHuntRow

SIGN_IN: dict[str, JsonValue] = {
    "user_id": "user:jmeier",
    "ip_id": "ip:198.51.100.10",
    "first_seen": "2026-10-01T07:12:00.000000Z",
    "last_seen": "2026-10-01T09:40:00.000000Z",
    "sign_ins": "3",
}
PROXY: dict[str, JsonValue] = {
    "ip_id": "ip:203.0.113.47",
    "device_id": "device:laptop-zh-0412",
    "user_id": "user:jmeier",
    "first_seen": "2026-11-04T13:07:00.000000Z",
    "last_seen": "2026-11-04T13:10:00.000000Z",
    "hits": "4",
}


def test_both_kinds_are_registered_with_their_models() -> None:
    hunt = query_kind("lakehouse", "hunt")
    baseline = query_kind("ueba", "peer_baseline")
    assert (hunt.params_model, hunt.result_model) == (HuntQuery, HuntRecord)
    assert (baseline.params_model, baseline.result_model) == (PeerBaselineQuery, PeerBaseline)
    assert not hunt.tier0
    assert {"lakehouse.hunt", "ueba.peer_baseline"} <= set(QUERY_KINDS)


def test_a_hunt_row_becomes_entity_ids_a_time_and_a_count() -> None:
    assert hunt_row(SIGN_IN) == LakehouseHuntRow(
        entity_ids=["user:jmeier", "ip:198.51.100.10"],
        at=datetime(2026, 10, 1, 7, 12, tzinfo=UTC),
        count=3,
    )
    assert hunt_row(PROXY).entity_ids == [
        "ip:203.0.113.47",
        "device:laptop-zh-0412",
        "user:jmeier",
    ]


@pytest.mark.parametrize(
    "row",
    [
        {**SIGN_IN, "display_name": "J. Meier"},
        {**SIGN_IN, "user_agent": "Mozilla/5.0"},
        {**SIGN_IN, "sign_ins": "-1"},
        {**SIGN_IN, "sign_ins": "many"},
        {**SIGN_IN, "user_id": "jmeier"},
        {**SIGN_IN, "first_seen": "yesterday"},
        {key: value for key, value in SIGN_IN.items() if key != "first_seen"},
        {key: value for key, value in SIGN_IN.items() if key not in {"user_id", "ip_id"}},
        {**SIGN_IN, "Payload": "x"},
        {f"e{i}_id": f"ip:198.51.100.{i}" for i in range(9)}
        | {"at": "2026-10-01T07:12:00Z", "n": "1"},
    ],
)
def test_anything_but_ids_times_and_one_count_fails_the_row(row: dict[str, JsonValue]) -> None:
    with pytest.raises(ValidationError):
        HuntRecord.model_validate(row)
    with pytest.raises(HuntRowError) as raised:
        hunt_row(row)
    assert "J. Meier" not in str(raised.value)
    assert "Mozilla" not in str(raised.value)


def test_hunt_params_are_typed_and_bounded() -> None:
    base = {"templateId": "sign_ins_of_user", "entityId": "user:jmeier"}
    HuntQuery.model_validate(
        {**base, "since": "2025-11-06T00:00:00Z", "until": "2026-11-06T00:00:00Z"}
    )
    for since, until in (
        ("2026-11-06T00:00:00Z", "2026-11-06T00:00:00Z"),
        ("2025-11-01T00:00:00Z", "2026-11-06T00:00:00Z"),
        ("2026-11-01T00:00:00", "2026-11-06T00:00:00Z"),
    ):
        with pytest.raises(ValidationError):
            HuntQuery.model_validate({**base, "since": since, "until": until})
    with pytest.raises(ValidationError):
        HuntQuery.model_validate(
            {
                **base,
                "since": "2026-11-01T00:00:00Z",
                "until": "2026-11-06T00:00:00Z",
                "statement": "SELECT 1",
            }
        )


def test_a_peer_baseline_is_counts_per_metric() -> None:
    item = {
        "peer_group_id": "group:gg-zh-finance",
        "metric": "sign_ins",
        "members": "3",
        "samples": "1200",
        "p50": "2",
        "p90": "4",
        "p99": "4",
    }
    assert PeerBaseline.model_validate(item).p90 == 4
    for broken in ({**item, "p50": "9"}, {**item, "note": "x"}, {**item, "metric": "Sign ins"}):
        with pytest.raises(ValidationError):
            PeerBaseline.model_validate(broken)
    PeerBaselineQuery.model_validate(
        {"peerGroupId": "group:gg-zh-finance", "since": "2026-05-01", "until": "2026-11-01"}
    )
    with pytest.raises(ValidationError):
        PeerBaselineQuery.model_validate(
            {"peerGroupId": "group:gg-zh-finance", "since": "2024-01-01", "until": "2026-11-01"}
        )
