"""The test of UEBA's `gold.ipynb` (NB-041): Silver sign-ins become sign-in activities, and
an endpoint threat on a machine with one logged-on directory user becomes that user's
malware alert, as UEBA's collector decides today; Exabeam's alerts about users become
`external_risk` as Exabeam scored them, and change nothing else (FT-021). Synthetic data
only."""

from pathlib import Path
from typing import Final

import pytest
from knots import Json, JsonObject
from knots.testing import Flow, FlowResult

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "gold.ipynb")
ACTIVITY: Final = "gold.ueba.user_activity"


def sign_in(sign_in_id: str = "entra-signin-1", **fields: Json) -> JsonObject:
    return {
        "sourceId": "entra-id",
        "signInId": sign_in_id,
        "userId": "user:jmeier",
        "userPrincipalName": "jmeier@privatbank.example",
        "at": "2026-10-28T08:47:00+00:00",
        "success": False,
        "city": "Zurich",
        "ipId": "ip:203.0.113.88",
        "riskLevel": "high",
        **fields,
    }


READ: Final = "2026-10-28T09:00:00+00:00"
EARLIER: Final = "2026-10-28T08:45:00+00:00"


def account(login: str, seen: str = READ, source: str = "active-directory") -> JsonObject:
    return {
        "sourceId": source,
        "userId": f"user:{login}",
        "login": login,
        "accountKind": "directory" if source == "active-directory" else "cloud",
        "displayName": login,
        "userPrincipalName": f"{login}@privatbank.example",
        "department": None,
        "office": None,
        "title": None,
        "enabled": True,
        "passwordLastSetAt": None,
        "mustChangePassword": None,
        "riskLevel": None,
        "riskState": None,
        "seenAt": seen,
        "position": None,
    }


def machine(
    machine_id: str,
    *users: str,
    dns: str = "laptop-zh-0412.corp.privatbank.example",
    seen: str = READ,
) -> JsonObject:
    return {
        "sourceId": "defender-endpoint",
        "machineId": machine_id,
        "deviceId": f"device:{dns.split('.')[0]}",
        "computerDnsName": dns,
        "loggedOnUsers": list(users),
        "seenAt": seen,
    }


def threat(external_id: str = "da-0001", machine_id: str = "m-1", **fields: Json) -> JsonObject:
    return {
        "sourceId": "defender-endpoint",
        "externalId": external_id,
        "machineId": machine_id,
        "at": "2026-10-28T08:47:00+00:00",
        "category": "CredentialAccess",
        "threatFamilyName": "VaultLeech",
        "classification": None,
        "position": 0,
        "seenAt": READ,
        **fields,
    }


def run(
    sign_ins: list[JsonObject] | None = None,
    accounts: list[JsonObject] | None = None,
    machines: list[JsonObject] | None = None,
    threats: list[JsonObject] | None = None,
    external: list[JsonObject] | None = None,
) -> FlowResult:
    return FLOW.run(
        inputs={
            "silver.cloud_sign_ins@entra-id": sign_ins or [],
            "gold.identity.identities": accounts or [],
            "silver.endpoint_machines@defender-endpoint": machines or [],
            "silver.endpoint_threats@defender-endpoint": threats or [],
            "silver.ueba_risk_alerts@exabeam": external or [],
        }
    )


def test_a_sign_in_becomes_a_sign_in_activity_with_its_upn() -> None:
    result = run(sign_ins=[sign_in()])
    assert result.records(ACTIVITY) == [
        {
            "sourceId": "entra-id",
            "activityId": "entra-signin-1",
            "userId": "user:jmeier",
            "kind": "sign_in",
            "at": "2026-10-28T08:47:00+00:00",
            "city": "Zurich",
            "success": False,
            "userPrincipalName": "jmeier@privatbank.example",
        }
    ]
    assert result.refused == []


def test_a_sign_in_the_contract_cannot_key_is_left_out() -> None:
    assert run(sign_ins=[sign_in("a sign in"), sign_in("x" * 201)]).records(ACTIVITY) == []


def test_malware_on_a_users_own_device_is_that_users_with_its_read() -> None:
    result = run(
        accounts=[account("jmeier"), account("msteiner"), account("jmeier", source="entra-id")],
        machines=[machine("m-1", "JMeier", "localadmin")],
        threats=[threat()],
    )
    assert result.records(ACTIVITY) == [
        {
            "sourceId": "defender-endpoint",
            "activityId": "da-0001",
            "userId": "user:jmeier",
            "kind": "malware_alert",
            "at": "2026-10-28T08:47:00+00:00",
            "alertId": "da-0001",
            "deviceId": "device:laptop-zh-0412",
            "deviceName": "LAPTOP-ZH-0412",
            "threat": "VaultLeech",
            "seenAt": READ,
            "listedAt": READ,
            "position": 0,
        }
    ]
    assert result.records("gold.ueba.activity_reads") == [
        {"sourceId": "defender-endpoint", "observedAt": READ}
    ]


@pytest.mark.parametrize(
    "found",
    [
        threat(classification="FalsePositive"),
        threat(threatFamilyName=None),  # no family, and not a malware category
        threat(threatFamilyName=None, category="malware"),  # not the product's spelling
        threat(machine_id="m-unknown"),
        threat(external_id="da-\u00fcml\u00e4ut"),  # not a key of the contract
    ],
)
def test_an_alert_that_is_not_malware_on_an_own_device_is_left_out(found: JsonObject) -> None:
    result = run(accounts=[account("jmeier")], machines=[machine("m-1", "jmeier")], threats=[found])
    assert result.records(ACTIVITY) == []


def test_only_the_latest_reads_decide_and_a_shared_machine_is_nobodys() -> None:
    result = run(
        accounts=[account("jmeier"), account("msteiner"), account("left", seen=EARLIER)],
        machines=[
            machine("m-1", "jmeier"),
            machine("m-2", "jmeier", "msteiner", dns="kiosk-01"),
            machine("m-3", "left", dns="old-01"),  # its user left the directory
            machine("m-4", "jmeier", dns="gone-01", seen=EARLIER),  # not in the latest read
        ],
        threats=[
            threat("da-1", category="Ransomware", threatFamilyName=None),
            threat("da-2", machine_id="m-2"),
            threat("da-3", machine_id="m-3"),
            threat("da-4", machine_id="m-4"),
        ],
    )
    [found] = result.records(ACTIVITY)
    assert (found["activityId"], found["threat"]) == ("da-1", None)


def test_without_machines_there_is_no_read_to_name() -> None:
    result = run(accounts=[account("jmeier")], threats=[threat()])
    assert result.records(ACTIVITY) == []
    assert result.records("gold.ueba.activity_reads") == []


EXTERNAL: Final = "gold.ueba.external_risk"


def risk_alert(alert_id: str = "2d354c7f-e6e3-5f02-8c7d-e39611811861") -> JsonObject:
    return {
        "sourceId": "exabeam",
        "alertId": alert_id,
        "userId": "user:jmeier",
        "riskScore": 61,
        "priority": "HIGH",
        "alertName": "Multiple Anomalies",
        "createdAt": "2026-10-28T08:12:00+00:00",
        "useCases": ["Compromised Credentials"],
        "techniques": ["T1078"],
        "rules": [
            {
                "ruleId": "FL-UA-F-ext",
                "name": "Failed sign-in from an address never seen for this user",
                "reason": None,
                "riskScore": 20,
                "observedAt": None,
            }
        ],
    }


def test_an_external_alert_is_kept_as_the_product_scored_it() -> None:
    result = run(external=[risk_alert()])
    assert result.records(EXTERNAL) == [risk_alert()]
    assert result.records(ACTIVITY) == []
    assert result.refused == []


def test_exabeams_alerts_change_nothing_the_built_in_score_reads() -> None:
    """The switch off changes nothing: KNOTS Simple UEBA's datasets are the same with and
    without Exabeam's alerts, so the built-in score cannot move because of them."""
    inputs: dict[str, list[JsonObject]] = {
        "sign_ins": [sign_in()],
        "accounts": [account("jmeier")],
        "machines": [machine("m-1", "jmeier")],
        "threats": [threat()],
    }
    without = run(**inputs)
    with_external = run(**inputs, external=[risk_alert(), risk_alert("other-alert")])
    for dataset in (ACTIVITY, "gold.ueba.activity_reads"):
        assert with_external.records(dataset) == without.records(dataset)
    assert without.records(EXTERNAL) == []
    assert len(with_external.records(EXTERNAL)) == 2
