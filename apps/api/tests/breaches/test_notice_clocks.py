"""AN-051: the data-subject clocks are met by a notice because the regime data says so
(``satisfiedByNotice``), not because code names them.

Demo version 3 marks ``fadp-art24:subjects`` and ``gdpr-art34:communication``; the other
breach tests run on it (``conftest.compliance_v3``). Under a PROD version without the flag,
such as demo version 2 on a stack upgraded to this release before demo version 3 is
promoted, those clocks are met by a submission only: closing a breach whose notice is sent,
or whose dispensation is documented, is refused with ``deadline_open``. That is stricter,
and these tests prove it is meant (``docs/runbook.md``, the upgrade notes).
"""

import shutil
from collections.abc import Iterator

import httpx
import pytest

from vibesoar_api.compliance.service import met_by_notice
from vibesoar_compliance import DEFAULT_DATA_DIR, Catalog, CatalogCache, RegimeDocument
from vibesoar_compliance.config.active import use_compliance
from vibesoar_compliance.config.compiled import CompiledCompliance

from . import helpers as h
from .conftest import V2, Caller
from .test_closure import fadp_reported


@pytest.fixture(scope="session")
def compliance_v2_only(tmp_path_factory: pytest.TempPathFactory) -> CompiledCompliance:
    """Demo version 2 as it is in PROD before demo version 3: no ``satisfiedByNotice``."""
    target = tmp_path_factory.mktemp("compliance-v2") / "data"
    shutil.copytree(DEFAULT_DATA_DIR, target)
    for path in V2.glob("regime-*.yaml"):
        (target / "regimes" / f"{path.stem.removeprefix('regime-')}.yaml").write_bytes(
            path.read_bytes()
        )
    return CompiledCompliance.from_catalog(CatalogCache(target).get())


@pytest.fixture
def prod_without_the_flag(versions: None, compliance_v2_only: CompiledCompliance) -> Iterator[None]:
    """Inside the conftest's ``versions``, so this one is active."""
    del versions
    with use_compliance(compliance_v2_only):
        yield


def test_demo_version_2_has_no_notice_rule_and_version_3_marks_the_two_clocks(
    compliance_v2_only: CompiledCompliance, compliance_v3: CompiledCompliance
) -> None:
    def marked(compiled: CompiledCompliance) -> set[str]:
        return {
            f"{doc.id}:{rule.id}"
            for doc in compiled.regimes.values()
            for rule in doc.regime.deadlines
            if rule.satisfied_by_notice
        }

    assert marked(compliance_v2_only) == set()
    assert marked(compliance_v3) == {"fadp-art24:subjects", "gdpr-art34:communication"}


@pytest.mark.usefixtures("prod_without_the_flag")
async def test_without_the_flag_a_sent_notice_never_meets_the_subject_clock(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await fadp_reported(client, caller, {"subjectInformationNeeded": "yes"})
    letter = await h.notice(client, caller, ticket)
    assert (await h.decide_notice(client, caller, letter)).status_code == 200
    caller.use("dpo-ch-1")
    assert (await h.sent(client, caller, letter, caller.now)).status_code == 200
    refused = await h.transition(client, ticket, "closed")
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"] == {
        "reason": "deadline_open",
        "deadlines": ["fadp-art24:subjects"],
    }


@pytest.mark.usefixtures("prod_without_the_flag")
@pytest.mark.parametrize(
    "information",
    [
        {"subjectInformationNeeded": "no"},
        {
            "subjectInformationNeeded": "dispensed",
            "subjectInformationGround": "public_announcement",
        },
    ],
    ids=["not_needed", "dispensed"],
)
async def test_without_the_flag_a_dispensation_never_meets_the_subject_clock(
    client: httpx.AsyncClient, caller: Caller, information: dict[str, object]
) -> None:
    ticket = await fadp_reported(client, caller, information)
    refused = await h.transition(client, ticket, "closed")
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"] == {
        "reason": "deadline_open",
        "deadlines": ["fadp-art24:subjects"],
    }


@pytest.mark.usefixtures("prod_without_the_flag")
async def test_without_the_flag_an_approved_notice_is_no_draft_for_the_subject_clock(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The notice is the subject clock's text only where the data marks the rule."""
    ticket = await fadp_reported(client, caller, {"subjectInformationNeeded": "yes"})
    letter = await h.notice(client, caller, ticket)
    assert (await h.decide_notice(client, caller, letter)).status_code == 200
    caller.use("dpo-ch-1")
    refused = await client.post(
        f"/tickets/{ticket}/reporting/fadp-art24/submissions",
        json={
            "ruleId": "subjects",
            "submittedAt": caller.now.isoformat(),
            "authorityReference": "MAILING-DEMO-0001",
        },
    )
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "draft_not_approved"


async def test_with_the_flag_an_approved_notice_is_the_subject_clocks_text(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await fadp_reported(client, caller, {"subjectInformationNeeded": "yes"})
    letter = await h.notice(client, caller, ticket)
    assert (await h.decide_notice(client, caller, letter)).status_code == 200
    caller.use("dpo-ch-1")
    recorded = await client.post(
        f"/tickets/{ticket}/reporting/fadp-art24/submissions",
        json={
            "ruleId": "subjects",
            "submittedAt": caller.now.isoformat(),
            "authorityReference": "MAILING-DEMO-0001",
        },
    )
    assert recorded.status_code == 201, recorded.text


def _fadp(compiled: CompiledCompliance) -> RegimeDocument:
    return compiled.regimes["fadp-art24"]


def test_a_version_in_flight_without_the_flag_keeps_the_clock_a_submission_clock(
    compliance_v2_only: CompiledCompliance, compliance_v3: CompiledCompliance
) -> None:
    """The stricter of the two versions (as for a rule's ``kind``): both must mark it. With a
    started version without the regime at all, the current one decides."""
    v2, v3 = _fadp(compliance_v2_only), _fadp(compliance_v3)
    assert met_by_notice(v3, None, "subjects")
    assert met_by_notice(v3, compliance_v3.catalog(), "subjects")
    assert not met_by_notice(v3, compliance_v2_only.catalog(), "subjects")
    assert not met_by_notice(v2, compliance_v3.catalog(), "subjects")
    assert not met_by_notice(v2, None, "subjects")
    assert not met_by_notice(v3, None, "report")
    assert not met_by_notice(v3, None, "no-such-rule")
    assert met_by_notice(v3, Catalog(), "subjects")
