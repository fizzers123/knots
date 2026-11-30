"""Acceptance: a scan of the seed for real-looking IBANs, card numbers or AHV numbers finds
nothing. Also: only documentation IP ranges, only ``.example`` domains, only the cast."""

from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from vibesoar_db.models import ActivityEntry
from vibesoar_db.seed import demo
from vibesoar_db.seed.demo import org
from vibesoar_db.seed.demo.rows import ENTITIES

from .conftest import SeededDatabase
from .scanner import (
    card_scheme,
    find_ahv_numbers,
    find_card_numbers,
    find_ibans,
    find_non_documentation_ips,
    find_real_domains,
    iban_checksum_ok,
    luhn_ok,
    scan,
    scan_sensitive_numbers,
)
from .support import dump_text

SOURCES = sorted(Path(demo.__file__).parent.glob("*.py"))
CLEAN: dict[str, list[str]] = {"iban": [], "card": [], "ahv": [], "ip": [], "domain": []}


def make_iban(country: str, bban: str) -> str:
    """An IBAN with valid check digits (ISO 13616) for an invented account. The samples are
    computed here, so no real-looking number is written down."""
    digits = "".join(str(int(c, 36)) for c in bban + country + "00")
    check = 98 - int(digits) % 97
    return f"{country}{check:02d}{bban}"


def make_card(prefix: str, length: int) -> str:
    body = prefix + "3" * (length - len(prefix) - 1)
    for check in "0123456789":
        if luhn_ok(body + check):
            return body + check
    msg = "unreachable"
    raise AssertionError(msg)


def make_ahv(body: str) -> str:
    """756 + 9 digits + EAN-13 check digit, formatted 756.xxxx.xxxx.xx."""
    digits = "756" + body
    total = sum(int(d) * (3 if i % 2 else 1) for i, d in enumerate(digits))
    full = digits + str((10 - total % 10) % 10)
    return f"{full[:3]}.{full[3:7]}.{full[7:11]}.{full[11:]}"


def group(value: str, size: int = 4) -> str:
    return " ".join(value[i : i + size] for i in range(0, len(value), size))


def test_scanner_finds_a_valid_iban_in_any_format() -> None:
    iban = make_iban("CH", "0000" + "1" * 13)
    assert iban_checksum_ok(iban)
    assert find_ibans(f"pay to {iban} today") == [iban]
    assert find_ibans(group(iban)) == [group(iban)]
    assert find_ibans(iban.lower()) == [iban]
    assert find_ibans(make_iban("DE", "1" * 18))


def test_scanner_ignores_iban_shapes_with_a_wrong_checksum() -> None:
    iban = make_iban("CH", "0000" + "1" * 13)
    broken = iban[:-1] + ("2" if iban[-1] != "2" else "3")
    assert not iban_checksum_ok(broken)
    assert find_ibans(broken) == []
    assert find_ibans("CVE-2025-0411 FINMA-2026-09-0117 SEC-INC-48213") == []


@pytest.mark.parametrize(("prefix", "length"), [("4", 16), ("51", 16), ("37", 15), ("6011", 16)])
def test_scanner_finds_luhn_valid_card_numbers(prefix: str, length: int) -> None:
    card = make_card(prefix, length)
    assert card_scheme(card) is not None
    assert find_card_numbers(f"card {card}.") == [card]
    assert find_card_numbers(group(card)) == [group(card)]
    assert find_card_numbers("-".join(group(card).split())) == ["-".join(group(card).split())]


def test_scanner_ignores_card_shapes_that_fail_luhn_or_scheme() -> None:
    card = make_card("4", 16)
    wrong = card[:-1] + str((int(card[-1]) + 1) % 10)
    assert find_card_numbers(wrong) == []
    no_scheme = make_card("9", 16)
    assert luhn_ok(no_scheme)
    assert find_card_numbers(no_scheme) == []
    card_inside_an_identifier = f"da{card}_1827364591"
    assert find_card_numbers(card_inside_an_identifier) == []


def test_scanner_finds_ahv_numbers_with_and_without_dots() -> None:
    ahv = make_ahv("123456789")
    assert find_ahv_numbers(f"AHV {ahv}") == [ahv]
    compact = ahv.replace(".", "")
    assert find_ahv_numbers(compact) == [compact]
    any_756_number = "756.0000.0000.00"
    assert find_ahv_numbers(any_756_number) == [any_756_number]


def test_scanner_ignores_numbers_that_are_not_ahv() -> None:
    assert find_ahv_numbers("755.1234.5678.97 or 756.1234.5678") == []
    assert find_ahv_numbers("17561234567890") == []


def test_scanner_flags_non_documentation_ips_and_real_domains() -> None:
    assert find_non_documentation_ips("10.20.30.40 and 192.0.2.45 and 203.0.113.0/24") == [
        "10.20.30.40"
    ]
    assert find_non_documentation_ips("0.0.0.0/0, version 10.0.22631, 198.51.100.16/28") == []
    assert find_non_documentation_ips("192.0.2.0/23") == ["192.0.2.0/23"]
    assert find_real_domains("a.b@example.net and www.example.com") == [
        "example.net",
        "www.example.com",
    ]
    assert find_real_domains("jmeier@privatbank.example, update-check.example, 7zFM.exe") == []


def test_scanner_finds_data_planted_in_the_database(demo_db: SeededDatabase) -> None:
    iban = make_iban("CH", "0000" + "2" * 13)
    with Session(demo_db.engine) as session:
        session.add(
            ActivityEntry(
                ticket_id="SEC-INC-48180",
                kind="comment",
                actor_id="rkeller",
                text_md=f"Refund to {iban}, card {make_card('4', 16)}, AHV {make_ahv('1' * 9)}",
                classification="confidential",
            )
        )
        session.flush()
        connection = session.connection()
        text = "\n".join(
            str(row[0])
            for row in connection.exec_driver_sql(
                "SELECT row_to_json(t)::text FROM activity_entries t"
            )
        )
        findings = scan(text)
        assert findings["iban"]
        assert findings["card"]
        assert findings["ahv"]
        session.rollback()


def test_seed_sources_contain_no_iban_card_or_ahv_numbers() -> None:
    assert SOURCES
    for path in SOURCES:
        findings = scan_sensitive_numbers(path.read_text(encoding="utf-8"))
        assert findings == {"iban": [], "card": [], "ahv": []}, path.name


def test_seeded_database_is_clean(demo_db: SeededDatabase) -> None:
    text = dump_text(demo_db.engine)
    assert "FW-REQ-31402" in text, "the dump holds the seed history"
    assert scan(text) == CLEAN


def test_only_the_invented_cast_appears() -> None:
    """The cast, in the order it came: the KNOTS people; KN-030's Daniel Roth's line manager,
    staff in requests and CMDB service owners; AN-015's DPOs of both controllers and their
    deputies; AN-026's HR case officer and Legal's two counsels; AN-047's cid-cleared
    investigator of Insider Risk."""
    cast = {
        "R. Keller", "A. Vogel", "M. Steiner", "R. Huber", "Internal Auditor", "Platform Admin",
        "KNOTS", "Jana Meier", "L. Hofer", "B. Frei", "S. Brunner", "P. Frei",
        "K. Zimmermann", "Second Platform Admin", "Tim Meyer", "Daniel Roth", "Nadia Ammann",
        "U. Lehmann", "R. Bachmann", "L. Fischer", "D. Weber", "C. Baumann", "T. Schmid",
        "F. Widmer", "L. Moser", "S. Graf", "E. Kunz", "B. Wyss", "P. Arnold", "M. Gerber",
        "N. Marti", "A. Brunold", "L. Schmit", "P. Wagner",
        "H. Baer", "Y. Lang", "M. Kessler",
        "E. Sutter",
    }  # fmt: skip  # a list of names, several per line
    assert {u.display_name for u in org.USERS} == cast
    people = {e.display_name for e in ENTITIES if e.kind == "user"}
    assert people <= cast


def test_every_mail_address_and_host_uses_example_domains() -> None:
    values: list[str] = []
    for entity in ENTITIES:
        values.append(entity.display_name)
        values.extend(entity.aliases)
        values.append(repr(entity.attributes))
    joined = "\n".join(values)
    assert find_real_domains(joined) == []
    assert find_non_documentation_ips(joined) == []
    assert "@privatbank.example" in joined
