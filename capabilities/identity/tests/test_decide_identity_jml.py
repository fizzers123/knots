"""KNOTS Simple Identity Governance, joiner, mover and leaver: synthetic people only."""

from collections.abc import Mapping
from pathlib import Path

from knots import JsonObject
from knots.testing import Flow, decision_item

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "decide-identity-jml.ipynb")
POINT = "identity_jml"


def work_item(prefix: str, context: Mapping[str, object], number: int = 1) -> JsonObject:
    return decision_item(f"ticket:{prefix}-{900000 + number}", context, point=POINT, number=number)


def held(*entries: tuple[str, str]) -> list[dict[str, str]]:
    return [{"entitlementId": key, "kind": kind} for key, kind in entries]


def assessed(item: JsonObject, **parameters: object) -> JsonObject:
    found = FLOW.run([item], parameters=parameters or None).decision_for(str(item["subject"]))
    assert found is not None
    return found


def proposed(record: Mapping[str, object]) -> list[tuple[str, str, str]]:
    findings = record["findings"]
    assert isinstance(findings, list)
    out = []
    for finding in findings:
        assert isinstance(finding, dict)
        fields = finding.get("fields", {})
        assert isinstance(fields, dict)
        out.append(
            (str(finding["kind"]), str(finding["messageKey"]), str(fields.get("entitlementId")))
        )
    return out


def test_a_joiner_gets_birthright_and_role_groups() -> None:
    record = assessed(
        work_item(
            "ACC-JNR",
            {
                "lifecycle": "joiner",
                "templateId": "finance-accountant",
                "templateGroupIds": ["gg-zh-finance", "gg-fs-zh01-finance-rw"],
                "held": [],
            },
        )
    )
    assert (record["verdict"], record["riskClass"]) == ("review", "low")
    assert proposed(record) == [
        ("grant_proposed", "identity.jml.grant", "gg-fs-zh01-finance-rw"),
        ("grant_proposed", "identity.jml.grant", "gg-zh-finance"),
        ("grant_proposed", "identity.jml.grant_birthright", "gg-zh-office-users"),
    ]


def test_a_mover_drops_the_old_role_and_what_lies_outside_the_new_one() -> None:
    context = {
        "lifecycle": "mover",
        "fromTemplateGroupIds": ["gg-zh-office-users", "gg-zh-client-advisory"],
        "toTemplateGroupIds": ["gg-zh-office-users", "gg-zh-payments-ops"],
        "held": [
            *held(
                ("gg-zh-office-users", "directory_group"),
                ("gg-zh-client-advisory", "directory_group"),
                ("payments-release", "application_role"),
            ),
            {"kind": "directory_group"},
            "broken",
        ],
    }
    record = assessed(work_item("ACC-MVR", context))
    assert (record["verdict"], record["riskClass"]) == ("review", "high")
    assert proposed(record) == [
        ("grant_proposed", "identity.jml.grant", "gg-zh-payments-ops"),
        ("removal_proposed", "identity.jml.removal", "gg-zh-client-advisory"),
        ("removal_proposed", "identity.jml.removal_outside_role", "payments-release"),
        ("privileged_entitlement", "identity.jml.privileged", "payments-release"),
    ]
    kept = assessed(work_item("ACC-MVR", context), remove_outside_role_on_move=False)
    assert [p[2] for p in proposed(kept)] == ["gg-zh-payments-ops", "gg-zh-client-advisory"]


def test_a_leaver_loses_every_entitlement() -> None:
    record = assessed(
        work_item(
            "ACC-LVR",
            {
                "lifecycle": "leaver",
                "held": held(
                    ("gg-zh-soc", "directory_group"),
                    ("gg-zh-office-users", "directory_group"),
                    ("payments-viewer", "application_role"),
                ),
            },
        )
    )
    assert record["riskClass"] == "high"
    assert proposed(record) == [
        ("removal_proposed", "identity.jml.removal_leaver", "gg-zh-office-users"),
        ("removal_proposed", "identity.jml.removal_leaver", "gg-zh-soc"),
        ("removal_proposed", "identity.jml.removal_leaver", "payments-viewer"),
        ("privileged_entitlement", "identity.jml.privileged", "gg-zh-soc"),
    ]


def test_nothing_to_change_is_said_so() -> None:
    record = assessed(work_item("ACC-LVR", {"lifecycle": "leaver", "held": []}))
    assert (record["riskClass"], proposed(record)) == (
        "low",
        [("nothing_to_change", "identity.jml.nothing", "None")],
    )


def test_a_long_proposal_is_capped_with_a_count() -> None:
    many = held(*((f"gg-team-{n:03d}", "directory_group") for n in range(60)))
    record = assessed(work_item("ACC-LVR", {"lifecycle": "leaver", "held": many}))
    findings = record["findings"]
    assert isinstance(findings, list)
    assert len(findings) == 50
    assert findings[-1] == {
        "kind": "more_proposed",
        "severity": "medium",
        "messageKey": "identity.jml.more",
        "fields": {"count": 11},
    }


def test_unreadable_input_fails_closed() -> None:
    items = [
        work_item("ACC-JNR", {"lifecycle": "joiner", "held": []}, number=1),
        work_item("ACC-MVR", {"lifecycle": "retiree", "held": []}, number=2),
        work_item("ACC-LVR", {"lifecycle": "leaver"}, number=3),
        {**work_item("ACC-LVR", {}, number=4), "context": "not an object"},
    ]
    result = FLOW.run(items)
    assert [(a["verdict"], a["riskClass"]) for a in result.assessments] == [("unknown", "high")] * 4
    assert proposed(result.assessments[0]) == [
        ("input_missing", "identity.jml.input_missing", "None")
    ]
