"""The pure part of the CTI advisory step (AN-033, ADR 0030 CT5): which reports, their
text as plain text, their criteria in the form the applicability check parses, one report
per shared id, and what changed between two versions. Synthetic data only."""

from datetime import UTC, datetime, timedelta
from typing import Final

import pytest

from vibesoar_api.advisories import matching
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.silver import CtiReportRecord, CtiSoftware
from vibesoar_worker.cti_advisories import plan, trigger

T0: Final = datetime(2026, 10, 28, 6, 0, tzinfo=UTC)
SERVED: Final = "report--5d0e1f6a-0c1b-4e56-9a3b-7c2d4e5f6a7b"
REWRITTEN: Final = "report--6d0e1f6a-0c1b-4e56-9a3b-7c2d4e5f6a7b"
OTHER: Final = "report--7d0e1f6a-0c1b-4e56-9a3b-7c2d4e5f6a7b"
COLLECTION: Final = "ebc76be2-9180-5b2d-810d-269de39a3b17"


def record(stix_id: str = SERVED, at: datetime = T0, **fields: JsonValue) -> CtiReportRecord:
    document: dict[str, JsonValue] = {
        "sourceId": "taxii-cti",
        "instanceId": "cti-mock",
        "collectionId": COLLECTION,
        "advisories": True,
        "stixId": stix_id,
        "version": at.isoformat(),
        "name": "Invoice phishing with the 7-Zip bypass (CVE-2025-0411)",
        "description": "ZIP invoices (fictional).",
        "cveIds": ["CVE-2025-0411"],
        "tlp": "amber",
        "classification": "confidential",
    }
    document.update(fields)
    return CtiReportRecord.model_validate(document)


def test_title_and_description_are_plain_text_without_markup() -> None:
    hostile = record(
        name="<script>alert(1)</script> **7-Zip**‮",
        description="[click](https://evil.example) <img src=x onerror=1>\n\n# heading\x07",
    )
    title = plan.title(hostile)
    assert "‮" not in title
    assert title.startswith("<script>")
    text = plan.description(hostile, plan.criteria(hostile))
    assert "<img" not in text.replace("\\<img", "")
    assert "[click]" not in text.replace("\\[click\\]", "")
    assert "\n\\# heading" in text
    assert "\x07" not in text
    assert "`CVE-2025-0411`" in text


def test_the_description_is_cut_to_its_limit() -> None:
    long = record(description="A" * 20_000)
    assert len(plan.description(long, plan.criteria(long))) <= plan.MAX_DESCRIPTION


@pytest.mark.parametrize(
    ("software", "expected", "not_parsed"),
    [
        ([], ["CVE-2025-0411"], 0),
        (
            [CtiSoftware(name="7-Zip", version="24.08")],
            ["CVE-2025-0411", "product:7-zip = 24.08"],
            0,
        ),
        ([CtiSoftware(name="Archive Viewer")], ["CVE-2025-0411", "product:archive-viewer"], 0),
        ([CtiSoftware(name="7-Zip", version="before 24.09")], ["CVE-2025-0411"], 1),
        ([CtiSoftware(name="Tool / Suite", version="1.0")], ["CVE-2025-0411"], 1),
    ],
)
def test_criteria_from_vulnerabilities_and_software(
    software: list[CtiSoftware], expected: list[str], not_parsed: int
) -> None:
    """Every criterion is one the applicability check reads."""
    found = plan.criteria(record().model_copy(update={"software": software}))
    assert (list(found.texts), found.not_parsed) == (expected, not_parsed)
    for text in found.texts:
        parsed = matching.parse(text)
        assert parsed is not None
        assert parsed.text == text


SOFTWARE_REF: Final = "software--7d1e6c2a-3b4f-5a6e-8c9d-0e1f2a3b4c5d"


def test_software_silver_did_not_read_is_named_as_not_checked() -> None:
    unread = record(objectRefs=[SOFTWARE_REF])
    found = plan.criteria(unread)
    assert (list(found.texts), found.software_not_read) == (["CVE-2025-0411"], 1)
    assert "**Not checked:**" in plan.description(unread, found)
    read = unread.model_copy(update={"software": [CtiSoftware(name="7-Zip", version="24.08")]})
    assert plan.criteria(read).software_not_read == 0
    assert "**Not checked:**" not in plan.description(read, plan.criteria(read))


def test_the_classification_is_at_least_confidential() -> None:
    clear = record(tlp="clear", classification="internal")
    assert plan.classification(clear) is Classification.CONFIDENTIAL
    assert plan.classification(record(classification="cid")) is Classification.CID


def test_rows_that_share_an_id_are_one_report() -> None:
    first = plan.Version(record(), "v1")
    rewritten = plan.Version(record(REWRITTEN, T0 + timedelta(hours=1), originalIds=[SERVED]), "v2")
    other = plan.Version(record(OTHER), "v3")
    reports = plan.group([rewritten, other, first])
    assert [sorted(r.ids) for r in reports] == [sorted({SERVED, REWRITTEN}), [OTHER]]
    (merged, _) = reports
    assert merged.key_id == SERVED
    assert merged.newest is rewritten
    assert merged.at("v1") is first


def test_changed_fields_ignore_the_version() -> None:
    before = record()
    assert plan.changed_fields(before, record(at=T0 + timedelta(hours=1))) == []
    after = record(at=T0 + timedelta(hours=1), description="New.", revoked=True)
    assert plan.changed_fields(before, after) == ["description", "revoked"]


def test_eligible_needs_the_row_and_the_instance_in_force() -> None:
    configured = {"cti-mock": frozenset({COLLECTION})}
    assert plan.eligible(record(), configured)
    assert not plan.eligible(record(advisories=False), configured)
    assert not plan.eligible(record(), {})
    assert not plan.eligible(record(), {"cti-other": frozenset({COLLECTION})})


def test_advisory_collections_from_instance_attributes() -> None:
    found = plan.advisory_collections(
        [
            {"instanceId": "cti-mock", "advisoryCollections": f" {COLLECTION} , extra "},
            {"instanceId": "cti-none"},
            {"advisoryCollections": COLLECTION},
        ]
    )
    assert found == {"cti-mock": frozenset({COLLECTION, "extra"})}


def test_only_the_taxii_sources_report_rows_queue_a_run() -> None:
    rows: list[tuple[str, dict[str, JsonValue]]] = [
        ("cti_reports", {"instanceId": "cti-mock"}),
        ("cti_reports", {"instanceId": "cti-mock"}),
        ("cti_indicators", {"instanceId": "cti-opencti"}),
        ("cti_reports", {"instanceId": "Not An Instance"}),
    ]
    assert trigger.instances_of("taxii-cti", rows) == ["cti-mock"]
    assert trigger.instances_of("threat-intel", rows) == []
