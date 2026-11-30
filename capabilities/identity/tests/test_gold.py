"""The test of Identity's `gold.ipynb` (NB-041): accounts carry the inventory read they
were last in and their place there, sessions keep their Silver shape, and the ACEs of Active
Directory's shares become `share_access` memberships, each ACE with the rights as the product
sent them, in the ACL's order. Synthetic data only."""

from pathlib import Path
from typing import Final

from knots import Json, JsonObject
from knots.testing import Flow, FlowResult

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "gold.ipynb")
MEMBERSHIPS: Final = "gold.identity.memberships"
READ: Final = "2026-10-28T09:00:00+00:00"


def account(source: str, login: str, kind: str) -> JsonObject:
    return {
        "sourceId": source,
        "userId": f"user:{login}",
        "login": login,
        "accountKind": kind,
        "displayName": "Jana Meier",
        "userPrincipalName": f"{login}@privatbank.example",
        "department": "Finance",
        "office": "Zurich",
        "title": None,
        "enabled": True,
        "passwordLastSetAt": None,
        "mustChangePassword": None,
        "riskLevel": "none" if kind == "cloud" else None,
        "riskState": None,
    }


SESSION: Final[JsonObject] = {
    "sourceId": "citrix",
    "sessionId": "cvad-1",
    "userId": "user:jmeier",
    "hostId": "device:vda-zh-01",
    "clientDeviceId": None,
    "clientIpId": "ip:192.0.2.10",
    "applications": ["Outlook"],
    "state": "active",
    "protocol": "HDX",
    "startedAt": "2026-10-28T07:00:00+00:00",
    "endedAt": None,
}


def item(
    entity_id: str,
    kind: str,
    name: str,
    attributes: JsonObject,
    *,
    source: str = "active-directory",
    position: int | None = None,
) -> JsonObject:
    return {
        "sourceId": source,
        "entityId": entity_id,
        "kind": kind,
        "displayName": name,
        "attributes": attributes,
        "observedAt": READ,
        "position": position,
    }


GROUP: Final = item(
    "group:gg-fs-zh01-finance-rw",
    "group",
    "GG-FS-ZH01-Finance-RW",
    {"sAMAccountName": "GG-FS-ZH01-Finance-RW"},
)


def share(acl: Json, entity_id: str = "share:fs-zh01-finance", **attributes: Json) -> JsonObject:
    return item(
        entity_id,
        "share",
        "\\\\FS-ZH01\\Finance$",
        {"acl": acl, "dataOwnerId": "rhuber", "requestTicketId": "ACC-REQ-19044", **attributes},
        position=7,
    )


def run(
    directory: list[JsonObject],
    accounts: list[JsonObject] | None = None,
    sessions: list[JsonObject] | None = None,
    cloud: list[JsonObject] | None = None,
) -> FlowResult:
    accounts = accounts or []
    return FLOW.run(
        inputs={
            "silver.directory_accounts@active-directory": [
                a for a in accounts if a["sourceId"] == "active-directory"
            ],
            "silver.cloud_accounts@entra-id": [a for a in accounts if a["sourceId"] == "entra-id"],
            "silver.inventory@active-directory": directory,
            "silver.inventory@entra-id": cloud or [],
            "silver.vdi_sessions@citrix": sessions or [],
        }
    )


def test_accounts_carry_their_read_and_place_and_sessions_keep_their_shape() -> None:
    accounts = [
        account("active-directory", "jmeier", "directory"),
        account("entra-id", "jmeier", "cloud"),
        account("active-directory", "gone", "directory"),  # in no inventory read
    ]
    result = run(
        [item("user:jmeier", "user", "jmeier", {}, position=2)],
        accounts,
        [SESSION],
        cloud=[item("user:jmeier", "user", "Jana Meier", {}, source="entra-id")],
    )
    assert result.records("gold.identity.identities") == [
        {**accounts[0], "seenAt": READ, "position": 2},
        {**accounts[1], "seenAt": READ, "position": None},
    ]
    assert result.records("gold.identity.sessions") == [SESSION]
    assert result.refused == []


def test_an_ace_is_its_groups_access_with_the_products_rights() -> None:
    result = run([GROUP, share([{"group": "gg-fs-zh01-finance-rw", "rights": "Modify"}])])
    assert result.records(MEMBERSHIPS) == [
        {
            "sourceId": "active-directory",
            "kind": "share_access",
            "memberId": "group:gg-fs-zh01-finance-rw",
            "memberName": "gg-fs-zh01-finance-rw",
            "targetId": "share:fs-zh01-finance",
            "targetName": "\\\\FS-ZH01\\Finance$",
            "rights": ["Modify"],
            "grants": [{"rights": "Modify", "position": 0}],
            "grantedByRequestId": "ACC-REQ-19044",
            "dataOwnerId": "user:rhuber",
            "position": 7,
            "seenAt": READ,
        }
    ]
    assert result.refused == []


def test_each_ace_of_a_group_keeps_its_rights_and_place_and_unknown_groups_their_name() -> None:
    acl: list[Json] = [
        {"group": "GG-FS-ZH01-Finance-RW", "rights": ["Read", "Write"]},
        {"group": "GG-Archive", "rights": "Read"},
        {"group": "GG-FS-ZH01-Finance-RW", "rights": ["Read"]},
    ]
    result = run([GROUP, share(acl, requestTicketId="not a ticket", dataOwnerId=None)])
    found = {r["memberId"]: r for r in result.records(MEMBERSHIPS)}
    finance = found["group:gg-fs-zh01-finance-rw"]
    assert finance["grants"] == [
        {"rights": ["Read", "Write"], "position": 0},
        {"rights": ["Read"], "position": 2},
    ]
    assert finance["rights"] == ["Read", "Write"]
    assert found["group:gg-archive"]["memberName"] == "GG-Archive"
    assert {r["grantedByRequestId"] for r in found.values()} == {None}
    assert {r["dataOwnerId"] for r in found.values()} == {None}


def test_a_group_with_more_aces_than_the_contract_holds_keeps_the_first_twenty() -> None:
    acl: list[Json] = [{"group": "GG-A", "rights": f"R{n}"} for n in range(22)]
    [found] = run([share(acl)]).records(MEMBERSHIPS)
    grants = found["grants"]
    assert isinstance(grants, list)
    assert [g["position"] for g in grants if isinstance(g, dict)] == list(range(20))


def test_aces_the_contract_cannot_hold_are_left_out() -> None:
    acl: list[Json] = [
        "not an ace",
        {"group": "Domain Users", "rights": "Read"},  # a space: no entity id
        {"group": "GG-A", "rights": "M" * 65},
        {"group": "GG-B", "rights": []},
        {"group": "GG-C", "rights": [7]},
        {"group": "GG-D", "rights": 7},
        {"group": "", "rights": "Read"},
        {"rights": "Read"},
    ]
    result = run([share(acl), share("not a list", "share:fs-zh01-other")])
    assert result.records(MEMBERSHIPS) == []
    assert result.refused == []
