"""Frameworks and regimes as reference data, served from the (editable) data directory."""

from pathlib import Path

import httpx

from vibesoar_compliance import load_catalog

from .conftest import Caller


async def test_list_frameworks(client: httpx.AsyncClient) -> None:
    response = await client.get("/compliance/frameworks")
    assert response.status_code == 200
    (framework,) = response.json()
    assert framework["id"] == "nis2-art21"
    incident = next(c for c in framework["controls"] if c["id"] == "nis2-21-2-b")
    assert "detection" in incident["capabilities"]
    assert incident["evidenceQueries"] == [
        "incidents-handled-90d",
        "incidents-resolved-90d",
        "threat-hunts-90d",
    ]
    assert any(c["outOfScope"] for c in framework["controls"])


async def test_get_framework(client: httpx.AsyncClient) -> None:
    response = await client.get("/compliance/frameworks/nis2-art21")
    assert response.status_code == 200
    assert len(response.json()["controls"]) == 10


async def test_unknown_framework(client: httpx.AsyncClient) -> None:
    response = await client.get("/compliance/frameworks/iso-27001")
    assert response.status_code == 404
    assert response.json()["code"] == "not_found"


async def test_invalid_framework_id(client: httpx.AsyncClient) -> None:
    response = await client.get("/compliance/frameworks/NOT_A_SLUG")
    assert response.status_code == 422


async def test_list_regimes(client: httpx.AsyncClient, data_dir: Path) -> None:
    response = await client.get("/reporting/regimes")
    assert response.status_code == 200
    body = response.json()
    assert [r["id"] for r in body] == ["ch-isg", "dora", "finma"]
    expected = load_catalog(data_dir).regimes["dora"].regime.model_dump(mode="json", by_alias=True)
    assert body[1] == expected
    finma = body[2]
    assert finma["deadlines"][0]["offsets"] == [
        {"anchor": "discovered", "amount": 24, "unit": "hours", "submissionRef": None}
    ]


async def test_reference_data_needs_authentication(anonymous: httpx.AsyncClient) -> None:
    for path in ("/compliance/frameworks", "/reporting/regimes", "/reporting/deadlines"):
        response = await anonymous.get(path)
        assert response.status_code == 401, path


async def test_platform_admin_sees_reference_data_but_no_tickets(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("tadmin")
    assert (await client.get("/reporting/regimes")).status_code == 200
    response = await client.get("/reporting/deadlines")
    assert response.status_code == 200
    assert response.json() == []


async def test_invalid_data_fails_closed(client: httpx.AsyncClient, data_dir: Path) -> None:
    path = data_dir / "regimes" / "finma.yaml"
    path.write_text(path.read_text(encoding="utf-8") + "\nbogus: true\n", encoding="utf-8")
    response = await client.get("/reporting/regimes")
    assert response.status_code == 500
    assert response.json()["code"] == "internal"
    assert "bogus" not in response.text
