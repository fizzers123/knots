"""The test of `silver-taxii-cti.ipynb` (AN-032, ADR 0030 CT2 and CT4): STIX 2.1 objects of a
TAXII read become `silver.cti_indicators` and `silver.cti_reports`.

- the pattern parser: every supported comparison, an `OR` of them, and each reason an
  indicator is kept with `matchable: false`;
- TLP: the floors in code, the stricter of two markings, the mapping that only raises, the
  instance's default, TLP:RED refused and counted;
- a platform's rewrites: the served id is the key, the producer's ids are its aliases;
- one read's context (producer, links, CVE ids), its duplicates and `modified`-only versions.

Synthetic data only: documentation addresses, `.example` domains, fictional ids."""

from pathlib import Path
from typing import Final

import pytest
from knots import Json, JsonObject, SealedItem
from knots.testing import Flow, FlowResult, sealed_item

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "silver-taxii-cti.ipynb")
SOURCE: Final = "taxii-cti"
INDICATORS: Final = "silver.cti_indicators"
REPORTS: Final = "silver.cti_reports"
UUID: Final = "8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f"
INDICATOR: Final = f"indicator--{UUID}"
PRODUCER: Final = "identity--2f69fe09-5158-5275-8f19-417b650c9008"
MALWARE: Final = "malware--68c1f263-3e06-5a02-9fab-e96ae6ef675a"
VULNERABILITY: Final = "vulnerability--a5927fb1-6589-54d9-a046-8cdcd35a9ca1"
REPORT: Final = "report--5d0e1f6a-0c1b-4e56-9a3b-7c2d4e5f6a7b"
AMBER: Final = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
GREEN: Final = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
WHITE: Final = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
RED: Final = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed"
RED_2: Final = "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1"
CLEAR_2: Final = "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487"
STRICT_2: Final = "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003"
STRICT_OPENCTI: Final = "marking-definition--826578e1-40ad-459f-bc73-ede076f81f37"
PAP: Final = "marking-definition--c0d1e2f3-a4b5-4c6d-8e9f-0a1b2c3d4e5f"
SHA256: Final = "e4a92c7f1b5d3086a2e4c9f71b5d3a08e6c2a4f9d1b7e305c8a2e6f4d0b9c713"
MD5: Final = "d41d8cd98f00b204e9800998ecf8427e"
SHA1: Final = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
C2: Final = "[ipv4-addr:value = '203.0.113.47']"


def stix(kind: str, object_id: str, **fields: Json) -> JsonObject:
    found: JsonObject = {
        "type": kind,
        "spec_version": "2.1",
        "id": object_id,
        "created": "2026-10-28T06:00:00.000Z",
        "modified": "2026-10-28T06:00:00.000Z",
        "created_by_ref": PRODUCER,
        "object_marking_refs": [AMBER],
    }
    for name, value in fields.items():
        if value is None:
            found.pop(name, None)
        else:
            found[name] = value
    return found


def indicator(pattern: str = "[ipv4-addr:value = '203.0.113.47']", **fields: Json) -> JsonObject:
    base: JsonObject = {
        "name": "C2 203.0.113.47",
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": "2026-10-28T06:00:00.000Z",
        "indicator_types": ["malicious-activity"],
        "confidence": 85,
    }
    base.update(fields)
    return stix("indicator", str(base.pop("id", INDICATOR)), **base)


def item(data: JsonObject, request: str = "feed") -> SealedItem:
    record: JsonObject = {
        "id": str(data.get("id", "")),
        "kind": str(data.get("type", "")),
        "occurredAt": str(data.get("modified", "")),
        "entityIds": [],
        "payload": data,
    }
    return sealed_item(data, request=request, record=record, source=SOURCE)


def run(*objects: JsonObject, **parameters: object) -> FlowResult:
    return FLOW.run(parameters=parameters, inputs={"bronze.taxii-cti": [item(o) for o in objects]})


def one(*objects: JsonObject, **parameters: object) -> JsonObject:
    (found,) = run(*objects, **parameters).records(INDICATORS)
    return found


def values(pattern: str) -> list[tuple[str, str, str]]:
    found = one(indicator(pattern))
    listed = found["values"]
    assert isinstance(listed, list)
    return [
        (str(v["kind"]), str(v["value"]), str(v["entityId"])) for v in listed if isinstance(v, dict)
    ]


def reason(pattern: str, pattern_type: str = "stix") -> object:
    found = one(indicator(pattern, pattern_type=pattern_type))
    assert found["matchable"] is False
    assert found["values"] == []
    return found["notMatchableReason"]


# --- the pattern parser ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ("[ipv4-addr:value = '203.0.113.47']", ("ipv4-addr", "203.0.113.47", "ip:203.0.113.47")),
        ("[ipv4-addr:value = '203.0.113.47/32']", ("ipv4-addr", "203.0.113.47", "ip:203.0.113.47")),
        ("[ipv6-addr:value = '2001:DB8::47']", ("ipv6-addr", "2001:db8::47", "ip:2001:db8::47")),
        ("[ipv6-addr:value = '2001:db8::1/128']", ("ipv6-addr", "2001:db8::1", "ip:2001:db8::1")),
        (
            "[domain-name:value = 'Update-Check.example.']",
            ("domain-name", "update-check.example", "domain:update-check.example"),
        ),
        (
            "[url:value = 'https://update-check.example/api/v2/gate']",
            ("url", "https://update-check.example/api/v2/gate", "domain:update-check.example"),
        ),
        (
            f"[file:hashes.'SHA-256' = '{SHA256.upper()}']",
            ("sha256", SHA256, f"file:{SHA256}"),
        ),
        (f"[file:hashes.MD5 = '{MD5}']", ("md5", MD5, f"file:{MD5}")),
        (f"[file:hashes.'SHA-1' = '{SHA1}']", ("sha1", SHA1, f"file:{SHA1}")),
        (
            "[email-addr:value = 'Billing@Invoices-Portal.example']",
            ("email-addr", "billing@invoices-portal.example", "domain:invoices-portal.example"),
        ),
    ],
)
def test_every_supported_comparison(pattern: str, expected: tuple[str, str, str]) -> None:
    assert values(pattern) == [expected]


def test_an_or_of_comparisons_inside_and_across_observations() -> None:
    inside = "[ipv4-addr:value = '203.0.113.47' OR domain-name:value = 'update-check.example']"
    across = "([ipv4-addr:value = '203.0.113.47']) OR [domain-name:value = 'update-check.example']"
    expected = [
        ("ipv4-addr", "203.0.113.47", "ip:203.0.113.47"),
        ("domain-name", "update-check.example", "domain:update-check.example"),
    ]
    assert values(inside) == expected
    assert values(across) == expected
    assert values("[(ipv4-addr:value = '203.0.113.47') OR ipv4-addr:value = '203.0.113.47']") == [
        expected[0]
    ]
    escaped = "[domain-name:value = 'it\\'s.example' OR domain-name:value = 'a.example']"
    assert reason(escaped) == "value_invalid"  # the escaped quote is read, and refused


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        (
            "[ipv4-addr:value = '203.0.113.47' AND domain-name:value = 'a.example']",
            "operator_not_supported",
        ),
        (
            "[ipv4-addr:value = '203.0.113.47'] AND [domain-name:value = 'a.example']",
            "operator_not_supported",
        ),
        (
            "[ipv4-addr:value = '203.0.113.47'] FOLLOWEDBY [domain-name:value = 'a.example']",
            "operator_not_supported",
        ),
        ("[ipv4-addr:value = '203.0.113.47'] WITHIN 300 SECONDS", "qualifier_not_supported"),
        ("[ipv4-addr:value = '203.0.113.47'] REPEATS 5 TIMES", "qualifier_not_supported"),
        (
            "[ipv4-addr:value = '203.0.113.47'] START t'2026-10-28T00:00:00Z'"
            " STOP t'2026-10-29T00:00:00Z'",
            "qualifier_not_supported",
        ),
        ("[ipv4-addr:value != '203.0.113.47']", "comparison_not_supported"),
        ("[ipv4-addr:value NOT = '203.0.113.47']", "comparison_not_supported"),
        ("[domain-name:value LIKE '%.example']", "comparison_not_supported"),
        ("[domain-name:value MATCHES '^a']", "comparison_not_supported"),
        ("[ipv4-addr:value ISSUBSET '203.0.113.0/24']", "comparison_not_supported"),
        ("[ipv4-addr:value IN ('203.0.113.1', '203.0.113.2')]", "comparison_not_supported"),
        ("[network-traffic:dst_port > 443]", "comparison_not_supported"),
        ("[EXISTS file:name]", "comparison_not_supported"),
        ("[file:name = 'invoice.zip']", "object_path_not_supported"),
        ("[file:hashes.'SHA-512' = 'ab']", "object_path_not_supported"),
        ("[network-traffic:dst_ref.value = '203.0.113.47']", "object_path_not_supported"),
        ("[ipv4-addr:value = 203]", "value_invalid"),
        ("[ipv4-addr:value = true]", "value_invalid"),
        ("[ipv4-addr:value = h'cafe']", "value_invalid"),
        ("[ipv4-addr:value = '203.0.113.0/24']", "value_invalid"),
        ("[ipv4-addr:value = '2001:db8::1']", "value_invalid"),
        ("[ipv6-addr:value = '203.0.113.47']", "value_invalid"),
        ("[ipv4-addr:value = 'not-an-address']", "value_invalid"),
        ("[file:hashes.'SHA-256' = 'abc']", "value_invalid"),
        ("[file:hashes.MD5 = 'zz1d8cd98f00b204e9800998ecf8427e']", "value_invalid"),
        ("[url:value = 'https://[2001:db8::1]/gate']", "value_invalid"),
        ("[url:value = 'not a url']", "value_invalid"),
        ("[email-addr:value = 'no-domain']", "value_invalid"),
        ("[email-addr:value = '@invoices-portal.example']", "value_invalid"),
        ("[domain-name:value = 'no_tld']", "value_invalid"),
        ("[ipv4-addr:value = '203.0.113.47'", "pattern_invalid"),
        ("ipv4-addr:value = '203.0.113.47'", "pattern_invalid"),
        ("[ipv4-addr:value = '203.0.113.47']]", "pattern_invalid"),
        ("[ipv4-addr:value '203.0.113.47']", "pattern_invalid"),
        ("[ipv4-addr:value = ]", "pattern_invalid"),
        ("[ipv4-addr:value =", "pattern_invalid"),
        ("[ipv4-addr:value = 'x'] WITHIN 300 MINUTES", "pattern_invalid"),
        ("[ipv4-addr:value = 'x'] WITHIN SECONDS", "pattern_invalid"),
        ("[ipv4-addr:value IN ('a' 'b')]", "pattern_invalid"),
        ("[ipv4-addr:value = '203.0.113.47'] ~", "pattern_invalid"),
        ("(" * 40 + "[ipv4-addr:value = '203.0.113.47']" + ")" * 40, "pattern_invalid"),
        ("[ipv4-addr:value ] '203.0.113.47']", "pattern_invalid"),
        # AN-090: a set holds primitive literals only, so a nested set is invalid, and a
        # deep one never reaches Python's recursion limit and fails the whole read
        ("[ipv4-addr:value IN (('203.0.113.47'))]", "pattern_invalid"),
        ("[ipv4-addr:value IN " + "(" * 1500 + "'a'" + ")" * 1500 + "]", "pattern_invalid"),
    ],
)
def test_each_reason_an_indicator_is_not_matchable(pattern: str, expected: str) -> None:
    assert reason(pattern) == expected


@pytest.mark.parametrize("pattern_type", ["sigma", "yara", "snort", "suricata", "pcre"])
def test_other_pattern_types_are_kept_not_matchable(pattern_type: str) -> None:
    assert reason("title: 7-Zip spawning PowerShell", pattern_type) == "pattern_type_not_stix"


def test_more_than_100_values_are_too_many() -> None:
    many = " OR ".join(f"[domain-name:value = 'h{n}.example']" for n in range(101))
    assert reason(many) == "too_many_values"
    exactly = " OR ".join(f"[domain-name:value = 'h{n}.example']" for n in range(100))
    assert len(values(exactly)) == 100


# --- the record ---------------------------------------------------------------------------


def test_a_matchable_indicator_with_its_read_context() -> None:
    producer = stix(
        "identity",
        PRODUCER,
        name="Example National CERT (fictional)",
        object_marking_refs=[WHITE],
        created_by_ref=None,
    )
    relationships = [
        stix(
            "relationship",
            "relationship--0f4d2b1e-6d3a-4f1b-9e2c-1a2b3c4d5e6f",
            relationship_type="indicates",
            source_ref=INDICATOR,
            target_ref=MALWARE,
        ),
        stix(
            "relationship",
            "relationship--1f4d2b1e-6d3a-4f1b-9e2c-1a2b3c4d5e6f",
            relationship_type="exploits",
            source_ref=MALWARE,
            target_ref=VULNERABILITY,
        ),
    ]
    malware = stix("malware", MALWARE, name="VaultLeech", is_family=True)
    found = one(
        indicator(valid_until="2027-07-30T06:00:00.000Z"), producer, malware, *relationships
    )
    assert found == {
        "sourceId": SOURCE,
        "instanceId": "cti-mock",
        "collectionId": "ebc76be2-9180-5b2d-810d-269de39a3b17",
        "stixId": INDICATOR,
        "originalIds": [],
        "version": "2026-10-28T06:00:00+00:00",
        "created": "2026-10-28T06:00:00+00:00",
        "name": "C2 203.0.113.47",
        "pattern": "[ipv4-addr:value = '203.0.113.47']",
        "patternType": "stix",
        "matchable": True,
        "notMatchableReason": None,
        "values": [{"kind": "ipv4-addr", "value": "203.0.113.47", "entityId": "ip:203.0.113.47"}],
        "indicatorTypes": ["malicious-activity"],
        "tlp": "amber",
        "classification": "confidential",
        "otherMarkingRefs": [],
        "confidence": 85,
        "validFrom": "2026-10-28T06:00:00+00:00",
        "validUntil": "2027-07-30T06:00:00+00:00",
        "revoked": False,
        "producerId": PRODUCER,
        "producerName": "Example National CERT (fictional)",
        "relatedRefs": [MALWARE],
    }


def test_a_platforms_rewritten_id_keeps_the_producers_ids_as_aliases() -> None:
    served = "indicator--0b6f1c2d-3e4f-5a6b-8c7d-9e0f1a2b3c4d"
    found = one(
        indicator(
            id=served,
            x_opencti_stix_ids=[
                INDICATOR,
                served,
                "report--5d0e1f6a-0c1b-4e56-9a3b-7c2d4e5f6a7b",
                7,
            ],
            extensions={
                "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba": {
                    "stix_ids": [INDICATOR, "indicator--not-an-id"]
                },
                "other": "x",
            },
            revoked=True,
            confidence=None,
        )
    )
    assert (found["stixId"], found["originalIds"]) == (served, [INDICATOR])
    assert (found["revoked"], found["confidence"]) == (True, None)


@pytest.mark.parametrize(
    ("refs", "tlp", "classification"),
    [
        ([WHITE], "clear", "internal"),
        ([CLEAR_2], "clear", "internal"),
        ([GREEN], "green", "internal"),
        ([AMBER], "amber", "confidential"),
        ([STRICT_2], "amber_strict", "confidential"),
        ([STRICT_OPENCTI], "amber_strict", "confidential"),
        ([GREEN, AMBER], "amber", "confidential"),
        ([], None, "confidential"),
        ([PAP], None, "confidential"),
    ],
)
def test_tlp_floors_and_the_stricter_of_two(
    refs: list[Json], tlp: object, classification: str
) -> None:
    found = one(indicator(object_marking_refs=refs))
    assert (found["tlp"], found["classification"]) == (tlp, classification)
    assert found["otherMarkingRefs"] == ([PAP] if PAP in refs else [])


def test_the_mapping_only_raises_and_the_default_applies_without_a_marking() -> None:
    raised = one(
        indicator(object_marking_refs=[GREEN]), tlp_classification={"green": "confidential"}
    )
    assert raised["classification"] == "confidential"
    kept = one(indicator(object_marking_refs=[AMBER]), tlp_classification={"amber": "internal"})
    assert kept["classification"] == "confidential"
    default = one(indicator(object_marking_refs=[]), default_classification="internal")
    assert default["classification"] == "internal"


@pytest.mark.parametrize("refs", [[RED], [RED_2], [GREEN, RED]])
def test_red_is_refused_whatever_the_mapping_says(refs: list[Json]) -> None:
    result = run(indicator(object_marking_refs=refs), tlp_classification={"red": "cid"})
    assert result.records(INDICATORS) == []
    assert list(result.rejected.values()) == ["tlp_red_refused"]


def test_a_deeply_nested_set_never_fails_the_other_objects_of_the_read() -> None:
    """AN-090: one crafted pattern is that indicator's reason, never the read's failure."""
    deep = indicator(
        "[ipv4-addr:value IN " + "(" * 1500 + "'a'" + ")" * 1500 + "]",
        id="indicator--0b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e",
    )
    result = run(deep, indicator())
    found = {str(r["stixId"]): r for r in result.records(INDICATORS)}
    assert found[INDICATOR]["matchable"] is True
    assert found[str(deep["id"])]["notMatchableReason"] == "pattern_invalid"


@pytest.mark.parametrize("red", [RED, RED_2])
def test_a_granular_red_marking_is_refused(red: str) -> None:
    """AN-090: TLP:RED on one property (``granular_markings``) refuses the whole object,
    as on the object itself: a RED description never reaches a report or an advisory."""
    marked = indicator(
        object_marking_refs=[GREEN],
        granular_markings=[{"marking_ref": red, "selectors": ["name"]}],
    )
    result = run(marked, tlp_classification={"red": "cid"})
    assert result.records(INDICATORS) == []
    assert list(result.rejected.values()) == ["tlp_red_refused"]


def test_a_granular_amber_raises_the_classification() -> None:
    found = one(
        indicator(
            object_marking_refs=[GREEN],
            granular_markings=[
                {"marking_ref": AMBER, "selectors": ["name"]},
                {"lang": "de", "selectors": ["name"]},
            ],
        )
    )
    assert (found["tlp"], found["classification"]) == ("amber", "confidential")


@pytest.mark.parametrize(
    ("parameters", "message"),
    [
        ({"default_classification": "secret"}, "default_classification"),
        ({"tlp_classification": {"white": "internal"}}, "tlp_classification"),
        ({"tlp_classification": {"green": "public"}}, "tlp_classification"),
    ],
)
def test_a_setting_outside_its_vocabulary_fails_the_run(
    parameters: dict[str, object], message: str
) -> None:
    with pytest.raises(RuntimeError, match=message):
        run(indicator(), **parameters)


def test_a_broken_object_is_rejected_with_field_names() -> None:
    result = run(
        indicator(pattern_type="STIX!"),
        indicator(
            id="indicator--1b6f1c2d-3e4f-5a6b-8c7d-9e0f1a2b3c4d", valid_until="2026-10-01T00:00:00Z"
        ),
        indicator(id="indicator--2b6f1c2d-3e4f-5a6b-8c7d-9e0f1a2b3c4d", spec_version="2.0"),
    )
    assert result.records(INDICATORS) == []
    assert sorted(result.rejected.values()) == ["schema", "schema", "schema"]
    fields = {tuple(s.fields) for s in result.skipped}
    assert ("validUntil",) in fields


def test_one_reads_duplicates_and_modified_only_versions_add_no_row() -> None:
    first = indicator()
    again = indicator()
    touched = indicator(modified="2026-11-16T12:30:00.000Z")
    changed = indicator(modified="2026-11-17T08:00:00.000Z", revoked=True)
    result = run(first, again, touched, changed)
    rows = result.records(INDICATORS)
    assert [(r["version"], r["revoked"]) for r in rows] == [
        ("2026-10-28T06:00:00+00:00", False),
        ("2026-11-17T08:00:00+00:00", True),
    ]
    assert sorted(result.rejected.values()) == ["duplicate", "unchanged"]


# --- reports, context and other objects -------------------------------------------------


def test_a_report_with_the_cve_ids_of_its_vulnerabilities() -> None:
    vulnerability = stix(
        "vulnerability",
        VULNERABILITY,
        name="CVE-2025-0411",
        external_references=[
            {"source_name": "cve", "external_id": "CVE-2025-0411"},
            {"source_name": "cve", "external_id": "not-a-cve"},
            {"source_name": "vendor", "external_id": "7ZIP-2025-1"},
        ],
    )
    report = stix(
        "report",
        REPORT,
        name="Invoice phishing with the 7-Zip Mark-of-the-Web bypass (CVE-2025-0411)",
        description="ZIP invoices exploit CVE-2025-0411 (fictional).",
        published="2026-10-28T06:00:00.000Z",
        report_types=["threat-report"],
        object_refs=[VULNERABILITY, MALWARE, INDICATOR],
    )
    result = run(report, vulnerability, advisories=False)
    (found,) = result.records(REPORTS)
    assert found["cveIds"] == ["CVE-2025-0411"]
    assert (found["advisories"], found["software"], found["classification"]) == (
        False,
        [],
        "confidential",
    )
    assert found["objectRefs"] == [VULNERABILITY, MALWARE, INDICATOR]
    assert found["published"] == "2026-10-28T06:00:00+00:00"


SOFTWARE: Final = "software--7d1e6c2a-3b4f-5a6e-8c9d-0e1f2a3b4c5d"
UNVERSIONED: Final = "software--8d1e6c2a-3b4f-5a6e-8c9d-0e1f2a3b4c5d"
RED_SOFTWARE: Final = "software--9d1e6c2a-3b4f-5a6e-8c9d-0e1f2a3b4c5d"
ELSEWHERE: Final = "software--ad1e6c2a-3b4f-5a6e-8c9d-0e1f2a3b4c5d"


def software(object_id: str, name: str, version: str | None, marking: str = WHITE) -> JsonObject:
    """A STIX Cyber-observable Object: no ``created``, ``modified`` or producer of its own."""
    found: JsonObject = {
        "type": "software",
        "spec_version": "2.1",
        "id": object_id,
        "name": name,
        "object_marking_refs": [marking],
    }
    if version is not None:
        found["version"] = version
    return found


def test_a_report_with_the_name_and_version_of_its_software() -> None:
    """AN-033: the referenced ``software`` of the same read gives the report its products
    (ADR 0030 CT5); one not in the read, or refused, adds none."""
    report = stix(
        "report",
        REPORT,
        name="Invoice phishing with the 7-Zip Mark-of-the-Web bypass (CVE-2025-0411)",
        object_refs=[SOFTWARE, UNVERSIONED, RED_SOFTWARE, ELSEWHERE, VULNERABILITY],
    )
    result = run(
        report,
        software(SOFTWARE, "7-Zip", "24.08"),
        software(UNVERSIONED, "Archive Viewer", None),
        software(RED_SOFTWARE, "Restricted Tool", "1.0", marking=RED),
    )
    (found,) = result.records(REPORTS)
    assert found["software"] == [
        {"name": "7-Zip", "version": "24.08"},
        {"name": "Archive Viewer", "version": None},
    ]
    assert sorted(result.rejected.values()) == ["tlp_red_refused"]


def test_context_objects_other_types_and_other_requests() -> None:
    red_identity = stix(
        "identity",
        "identity--0a0b0c0d-0e0f-4a1b-8c2d-3e4f5a6b7c8d",
        name="Restricted",
        object_marking_refs=[RED],
    )
    broken_identity = stix("identity", "identity--1a0b0c0d-0e0f-4a1b-8c2d-3e4f5a6b7c8d", name="")
    sighting = stix("sighting", "sighting--3f6a2d1c-8b4e-5a7f-9c0d-1e2f3a4b5c6d")
    objects = [red_identity, broken_identity, sighting, indicator()]
    items = [item(o) for o in objects] + [item(stix("report", REPORT, name="x"), request="objects")]
    result = FLOW.run(inputs={"bronze.taxii-cti": items})
    (row,) = result.records(INDICATORS)
    assert row["producerName"] is None
    assert result.records(REPORTS) == []
    assert sorted(result.rejected.values()) == ["not_read", "schema", "tlp_red_refused"]
    assert len(result.ignored) == 1
