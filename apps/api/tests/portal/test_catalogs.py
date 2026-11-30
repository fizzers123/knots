"""The employee-safe pickers: firewall objects, direct reports, and the staff directory."""

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.directory.service import direct_reports

from .conftest import Caller


async def _objects(client: httpx.AsyncClient, **params: str) -> list[dict[str, object]]:
    response = await client.get("/portal/firewall-objects", params=params)
    assert response.status_code == 200, response.text
    items = response.json()["items"]
    assert isinstance(items, list)
    return items


async def test_firewall_objects_are_internal_zones_and_service_instances_only(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The vendor portal holds internal data. Never the Payments Hub (cid data), the
    Finance service (confidential), the confidential zone or any host, whatever the
    environment."""
    caller.use("jmeier")
    test = await _objects(client, environment="TEST")
    assert [o["id"] for o in test] == [
        "service_instance:at-1402",
        "zone:office-clients",
        "zone:vendor-maintenance",
    ]
    vendor = test[0]
    assert (vendor["environment"], vendor["serviceId"]) == ("TEST", "AA-1401")
    prod = await _objects(client, environment="PROD")
    assert [o["id"] for o in prod] == ["zone:office-clients", "zone:vendor-maintenance"]
    zones = await _objects(client, environment="TEST", kind="zone", q="vendor")
    assert [o["id"] for o in zones] == ["zone:vendor-maintenance"]
    first = await client.get(
        "/portal/firewall-objects", params={"environment": "TEST", "limit": "1"}
    )
    cursor = first.json()["nextCursor"]
    rest = await _objects(client, environment="TEST", cursor=cursor)
    assert [o["id"] for o in rest] == ["zone:office-clients", "zone:vendor-maintenance"]
    bad = await client.get("/portal/firewall-objects", params={"environment": "STAGING"})
    assert bad.status_code == 422


async def test_direct_reports_are_the_active_people_one_manages(session: AsyncSession) -> None:
    """ "former" reports to droth too, but is inactive."""
    reports = await direct_reports(session, "droth")
    assert [(r.id, r.display_name) for r in reports] == [
        ("jmeier", "Jana Meier"),
        ("tmeyer", "Tim Meyer"),
    ]
    assert await direct_reports(session, "jmeier") == []


async def test_the_directory_is_for_staff_and_names_only(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """An inactive person is never listed, and ``%`` in the query is literal, not a
    wildcard."""
    caller.use("jmeier")
    assert (await client.get("/users")).status_code == 403
    caller.use("rkeller")
    response = await client.get("/users", params={"q": "meier"})
    assert response.status_code == 200, response.text
    assert response.json()["items"] == [{"id": "jmeier", "displayName": "Jana Meier"}]
    team = await client.get("/users", params={"groupId": "iam"})
    assert [u["id"] for u in team.json()["items"]] == ["lhofer"]
    page = (await client.get("/users", params={"limit": "2"})).json()
    assert [u["id"] for u in page["items"]] == ["avogel", "droth"]
    after = (await client.get("/users", params={"cursor": page["nextCursor"]})).json()
    ids = [u["id"] for u in after["items"]]
    assert ids[0] == "hleiter"
    inactive = "former"
    assert inactive not in ids
    literal = await client.get("/users", params={"q": "%e"})
    assert literal.json()["items"] == []
