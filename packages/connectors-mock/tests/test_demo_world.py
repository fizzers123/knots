"""Bug 2: the mocks hold the demo seed's world (SEC-INC-48213 at the seed's times)."""

from vibesoar_connectors_mock import SEEDED_STARTS, build_demo_suite, build_suite, demo
from vibesoar_connectors_mock.scenario import DEFENDER_ALERT_ID, SEC_INC_48213

START = SEEDED_STARTS[SEC_INC_48213.id]


async def test_defender_holds_the_alert_and_the_automatic_isolation_of_the_laptop() -> None:
    suite = build_demo_suite()
    assert demo.LAPTOP in suite.defender_endpoint.isolated
    alerts = [e for e in await suite.defender_endpoint.fetch_events(START) if e.kind == "alert"]
    assert [a.payload["id"] for a in alerts] == [DEFENDER_ALERT_ID]
    assert alerts[0].occurred_at == START + SEC_INC_48213.steps[8].offset


def test_both_mailboxes_got_the_phishing_mail_so_mail_purge_has_targets() -> None:
    suite = build_demo_suite()
    recipients = {m["recipientEmailAddress"] for m in suite.defender_office.messages.values()}
    assert recipients == {demo.upn("jmeier"), demo.upn("msteiner")}


def test_the_smb_flow_to_fs_zh01_is_allowed_by_rule_88() -> None:
    suite = build_demo_suite()
    smb = [row for row in suite.fortigate.traffic if row["policyid"] == 88]
    assert [(r["srcip"], r["dstip"], r["dstport"]) for r in smb] == [
        (demo.LAPTOP_IP, demo.FILE_SERVER_IP, 445)
    ]
    assert smb[0]["date"] == START.date().isoformat()


async def test_demo_suite_is_dated_like_the_seed_and_deterministic() -> None:
    one, two = build_demo_suite(), build_demo_suite()
    assert one.fortigate.traffic == two.fortigate.traffic
    assert one.defender_office.messages == two.defender_office.messages
    events = await one.defender_endpoint.fetch_events(START)
    assert min(e.occurred_at for e in events) >= START


def test_baseline_suite_stays_without_the_incident() -> None:
    assert demo.LAPTOP not in build_suite().defender_endpoint.isolated
