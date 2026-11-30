"""Test of the example flow: synthetic Graph alerts_v2 items end to end.

Every flow has a test like this one next to its notebook. It runs the whole notebook
through ``knots.testing`` on synthetic items only and must reach every line of every
code cell (100 % line coverage, ``# pragma: no cover`` does not count): an alert with
every kind of evidence, one without a device, other domains, and the items the flow
ignores or rejects.
"""

from pathlib import Path

from knots.testing import Flow

FLOW = Flow.load(Path(__file__).with_name("flow.ipynb"))


def alert(event_id: str, **payload: object) -> dict[str, object]:
    body: dict[str, object] = {
        "id": "da00000000000000001",
        "title": "Suspicious credential access",
        "severity": "high",
        "category": "CredentialAccess",
        "firstActivityDateTime": "2026-10-27T08:15:00Z",
        "mitreTechniques": ["T1555.003", "bogus"],
        "evidence": [],
    }
    body.update(payload)
    return {
        "id": event_id,
        "kind": "alert",
        "occurredAt": "2026-10-27T08:16:00Z",
        "entityIds": [],
        "payload": body,
    }


EVIDENCE = [
    {
        "@odata.type": "#microsoft.graph.security.deviceEvidence",
        "deviceDnsName": "LAPTOP-ZH-0412.corp.privatbank.example",
    },
    {
        "@odata.type": "#microsoft.graph.security.userEvidence",
        "userAccount": {"userPrincipalName": "rkeller@privatbank.example"},
    },
    {
        "@odata.type": "#microsoft.graph.security.userEvidence",
        "userAccount": {"accountName": "svc-backup", "domainName": "PRIVATBANK"},
    },
    {
        "@odata.type": "#microsoft.graph.security.userEvidence",
        "userAccount": {"accountName": "nodomain"},
    },
    {"@odata.type": "#microsoft.graph.security.userEvidence"},
    {"@odata.type": "#microsoft.graph.security.ipEvidence", "ipAddress": "203.0.113.47"},
    {"@odata.type": "#microsoft.graph.security.mailboxEvidence"},
]


def test_alert_with_evidence_becomes_a_signal() -> None:
    result = FLOW.run([alert("e1", evidence=EVIDENCE)])
    [signal] = result.signals
    assert signal == {
        "externalId": "da00000000000000001",
        "kind": "alert",
        "severity": "high",
        "title": "Suspicious credential access on LAPTOP-ZH-0412",
        "observedAt": "2026-10-27T08:15:00+00:00",
        "entityRefs": [
            "device:laptop-zh-0412",
            "user:rkeller",
            "user:svc-backup",
            "ip:203.0.113.47",
        ],
        "category": "credentialaccess",
        "techniques": ["T1555.003"],
    }


def test_alert_without_a_device_has_no_host_in_the_title() -> None:
    [signal] = FLOW.run([alert("e2", category=None)]).signals
    assert signal["title"] == "Suspicious credential access"
    assert signal["category"] is None
    assert signal["entityRefs"] == []


def test_other_domains_stay_qualified() -> None:
    evidence = [
        {
            "@odata.type": "#microsoft.graph.security.userEvidence",
            "userAccount": {"userPrincipalName": "xavier@partner.example"},
        }
    ]
    result = FLOW.run([alert("e3", evidence=evidence)], parameters={"internal_domains": []})
    assert result.signals[0]["entityRefs"] == ["user:xavier@partner.example"]


def test_other_kinds_are_ignored_and_broken_items_rejected() -> None:
    machine_action = {**alert("e4"), "kind": "machine_action"}
    broken = alert("e5", severity="urgent")
    result = FLOW.run([machine_action, broken])
    assert result.signals == []
    assert result.ignored == ["e4"]
    assert result.rejected == {"e5": "schema"}
