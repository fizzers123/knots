"""Acceptance: the threat model lists every mitigation with the issue that implements it."""

import re

import pytest

from .conftest import REPO

MODEL = REPO / "docs" / "threat-model.md"
PROGRESS = REPO / "docs/history/vibesoar/PROGRESS.md"
BACKLOG = REPO / "docs/history/vibesoar/VIBESOAR_BACKLOG.md"


def model() -> str:
    return MODEL.read_text(encoding="utf-8")


def section(title: str) -> str:
    text = model()
    match = re.search(rf"^## \d+\. {re.escape(title)}\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    assert match is not None, title
    return match.group(1)


def rows(text: str) -> list[list[str]]:
    found = []
    for line in text.splitlines():
        if line.startswith("|") and not re.match(r"^\|[-| ]+\|$", line):
            found.append([cell.strip() for cell in line.strip("|").split("|")])
    _header, *body = found
    return body


def register() -> dict[str, list[str]]:
    return {row[0]: row for row in rows(section("Mitigation register"))}


def known_issues() -> set[str]:
    return set(re.findall(r"^#### (VS-\d{3})", BACKLOG.read_text(encoding="utf-8"), re.M))


def test_every_mitigation_names_an_existing_issue() -> None:
    entries = register()
    assert len(entries) >= 40
    issues = known_issues()
    for mitigation_id, row in entries.items():
        assert re.fullmatch(r"MIT-\d{2}", mitigation_id), mitigation_id
        named = set(re.findall(r"VS-\d{3}", row[2]))
        assert named, f"{mitigation_id} names no issue"
        assert named <= issues, f"{mitigation_id} names an unknown issue: {named - issues}"


def test_every_mitigation_has_evidence() -> None:
    for mitigation_id, row in register().items():
        assert row[3], f"{mitigation_id} has no evidence"


def test_every_threat_uses_registered_mitigations_and_every_mitigation_is_used() -> None:
    entries = register()
    stride = section("STRIDE")
    threats = [row for row in rows(stride) if re.fullmatch(r"[STRIDE]\d+", row[0])]
    assert {row[0][0] for row in threats} == set("STRIDE")
    used: set[str] = set()
    for row in threats:
        ids = set(re.findall(r"MIT-\d{2}", row[2]))
        assert ids, f"threat {row[0]} has no mitigation"
        assert ids <= entries.keys(), f"threat {row[0]} uses unknown {ids - entries.keys()}"
        used |= ids
    unused = entries.keys() - used - {"MIT-41", "MIT-42", "MIT-46", "MIT-49", "MIT-34"}
    assert not unused, f"mitigations no threat refers to: {sorted(unused)}"


@pytest.mark.parametrize(
    "topic",
    ["connector credentials", "AD", "firewall", "JIT", "audit", "tier-0"],
)
def test_the_tier_0_focus_is_covered(topic: str) -> None:
    assert topic.lower() in model().lower()


def test_every_open_finding_from_progress_is_listed() -> None:
    progress = PROGRESS.read_text(encoding="utf-8")
    match = re.search(r"^## Open security findings\n(.*?)(?=^## |\Z)", progress, re.M | re.S)
    assert match is not None
    bullets = [b for b in match.group(1).splitlines() if b.startswith("- ")]
    assert bullets
    findings = section("Open findings")
    for bullet in bullets:
        keys = re.findall(r"VS-\d{3} review M\d+", bullet)
        keys += re.findall(r"\bF-[A-Z][A-Z-]*[A-Z]\b", bullet)
        if "uebaHr" in bullet:
            keys.append("uebaHr")
        if "Swagger" in bullet:
            keys.append("Swagger")
        if "DB owner" in bullet:
            keys.append("database owner in dev")
        if "ZAP" in bullet:
            keys.append("F-ZAP")
        assert keys, f"cannot identify the finding: {bullet}"
        for key in keys:
            assert key in findings, f"open finding missing from the threat model: {key}"


def test_m6_migration_is_documented_with_its_sql() -> None:
    m6 = section("M6: database roles, FORCE RLS and migration 0010")
    for table in ("action_runs", "access_sessions", "entities", "outbox", "audit_log"):
        assert table in m6 or table in section("Open findings"), table
    migration = "0010_owner_role_force_rls.py"
    assert migration in m6
    assert (REPO / "packages/db/src/vibesoar_db/migrations/versions" / migration).is_file()
    assert "IN ROLE app_rw" in m6
    assert "NOBYPASSRLS" in m6
    assert "vibesoar_backup" in m6


def test_zap_manual_run_is_documented() -> None:
    text = model()
    assert "zap-baseline.py" in text
    assert "zap-api-scan.py" in text
