"""What a CTI report makes of an advisory, as pure functions (AN-033, ADR 0030 CT5).

- **Which reports:** a ``report`` of ``silver.cti_reports`` whose row says
  ``advisories: true`` **and** whose collection the instance in force names in its
  ``advisoryCollections`` attribute (``config/connectors``). Both must agree: a Silver
  parameter alone never turns a collection into an advisory source.
- **One report, every version:** Silver keeps one row per version. A platform may rewrite
  ids (OpenCTI, CT2) and keep the producer's in ``originalIds``; rows of one instance that
  share any id are one report (:func:`group`). Its key id (:attr:`Report.key_id`) is the
  smallest of those ids, so the same report always gives the same key.
- **Title and description:** the report's ``name`` and ``description`` as plain text
  (control and format characters removed, whitespace collapsed per paragraph), escaped
  for markdown, so nothing from the source is a link, emphasis or HTML (NFR-11).
- **Criteria:** the referenced vulnerabilities' CVE ids (``cveIds``) and the referenced
  ``software`` as ``product:<name> = <version>`` (CT5). Today ``software`` never reaches
  Silver (the ``taxii-cti`` feed does not request it and maps no time for an SCO), so the
  criteria are CVE only; the description says so whenever the report references software,
  so an advisory never looks as if it checked a product. A software without a version is
  ``product:<name>``; a version that is not a plain version number (free text such as
  ``before 24.09``) is not parsed, the criterion is left out and counted, and the analyst
  adds it.
- **Classification:** at least ``confidential``. The CTI datasets classify a report's
  ``name``, ``description`` and ``software`` ``confidential`` (``vibesoar_contracts.silver``),
  and the TLP may ask for more (CT4: the record's classification); the advisory holds them.
- **What changed:** the content fields that differ between two versions
  (:func:`changed_fields`), ``version`` itself never counts: a version that differs only by
  ``modified`` is ``unchanged`` (CT2: ``modified`` is the platform's update time).
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.silver import CtiReportRecord, CtiSoftware
from vibesoar_policy.classification import rank
from vibesoar_worker.detection.text import plain_text

MAX_TITLE: Final = 300
MAX_DESCRIPTION: Final = 8000
MAX_CRITERIA: Final = 50
FLOOR: Final = Classification.CONFIDENTIAL
"""A CTI advisory is at least ``confidential``: the datasets classify the report's text so."""
SOFTWARE_PREFIX: Final = "software--"
NOT_CONTENT: Final = frozenset({"version", "sourceId", "instanceId", "advisories"})
"""Fields of a row that are not the report's content: never a change of their own."""

_MD_SPECIAL: Final = re.compile(r"([\\`*_\[\]<>|~!#])")
_PARAGRAPHS: Final = re.compile(r"\n\s*\n")
_PRODUCT: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$")
_VERSION: Final = re.compile(r"^\d[A-Za-z0-9._-]{0,49}$")
"""The names and versions ``vibesoar_api.advisories.matching`` parses (``product:``)."""


def escape(value: str) -> str:
    """Plain text in markdown: no links, emphasis, headings or HTML."""
    return _MD_SPECIAL.sub(r"\\\1", value)


def text_of(value: str, limit: int) -> str:
    """Producer text as escaped plain text, its paragraphs kept, at most ``limit``."""
    paragraphs = [plain_text(p, limit) for p in _PARAGRAPHS.split(value)]
    kept = "\n\n".join(escape(p) for p in paragraphs if p)
    return kept[:limit].rstrip("\\ ")


@dataclass(frozen=True)
class Version:
    """One Silver row of a report, with its version as Silver keys it."""

    record: CtiReportRecord
    version_key: str
    """``version`` exactly as the stored record key holds it (the last key field)."""


@dataclass(frozen=True)
class Report:
    """One report of one instance: every version Silver holds, oldest first."""

    instance_id: str
    ids: frozenset[str]
    versions: tuple[Version, ...]

    @property
    def key_id(self) -> str:
        return min(self.ids)

    @property
    def newest(self) -> Version:
        return self.versions[-1]

    def at(self, version_key: str) -> Version | None:
        return next((v for v in self.versions if v.version_key == version_key), None)


def _ids(record: CtiReportRecord) -> set[str]:
    return {record.stix_id, *record.original_ids}


def group(versions: Iterable[Version]) -> list[Report]:
    """The reports of ``versions``: per instance, rows that share an id are one report."""
    by_instance: dict[str, list[Version]] = {}
    for version in versions:
        by_instance.setdefault(version.record.instance_id, []).append(version)
    reports: list[Report] = []
    for instance_id, rows in sorted(by_instance.items()):
        groups: list[tuple[set[str], list[Version]]] = []
        for row in rows:
            ids = _ids(row.record)
            joined = [g for g in groups if g[0] & ids]
            merged_ids, merged_rows = set(ids), [row]
            for found in joined:
                merged_ids |= found[0]
                merged_rows += found[1]
                groups.remove(found)
            groups.append((merged_ids, merged_rows))
        for ids, members in groups:
            ordered = sorted(members, key=lambda v: (v.record.version, v.version_key))
            reports.append(Report(instance_id, frozenset(ids), tuple(ordered)))
    return sorted(reports, key=lambda r: (r.instance_id, r.key_id))


def eligible(record: CtiReportRecord, collections: Mapping[str, frozenset[str]]) -> bool:
    """A report of an advisory collection: the row and the instance in force agree."""
    return record.advisories and record.collection_id in collections.get(
        record.instance_id, frozenset()
    )


def _product(software: CtiSoftware) -> str | None:
    name = "-".join(software.name.lower().split())
    if not _PRODUCT.match(name):
        return None
    if software.version is None:
        return f"product:{name}"
    version = software.version.strip()
    if not _VERSION.match(version):
        return None
    return f"product:{name} = {version}"


@dataclass(frozen=True)
class Criteria:
    texts: tuple[str, ...]
    """In the order of the report: CVE ids, then products."""
    not_parsed: int
    """Software the criteria leave out (a name or version that is not plain)."""
    software_not_read: int = 0
    """Referenced ``software`` objects Silver did not resolve: their products are not among
    the criteria, and nothing about them is checked."""


def criteria(record: CtiReportRecord) -> Criteria:
    """The advisory's criteria from the report's vulnerabilities and software (CT5)."""
    found: list[str] = []
    not_parsed = 0
    for cve in record.cve_ids:
        if cve.upper() not in found:
            found.append(cve.upper())
    for software in record.software:
        product = _product(software)
        if product is None:
            not_parsed += 1
        elif product not in found:
            found.append(product)
    referenced = sum(1 for ref in record.object_refs if ref.startswith(SOFTWARE_PREFIX))
    unread = max(referenced - len(record.software), 0)
    return Criteria(tuple(found[:MAX_CRITERIA]), not_parsed, unread)


def classification(record: CtiReportRecord) -> Classification:
    return record.classification if rank(record.classification) > rank(FLOOR) else FLOOR


def title(record: CtiReportRecord) -> str:
    return plain_text(record.name, MAX_TITLE) or record.stix_id


def _code(value: str) -> str:
    return f"`{value}`"


def description(record: CtiReportRecord, found: Criteria) -> str:
    """The advisory's description: the report's text, then where it came from."""
    lines = [text_of(record.description, MAX_DESCRIPTION - 1000)] if record.description else []
    source = [
        f"- **Source:** CTI, instance {_code(record.instance_id)}, "
        f"collection {_code(record.collection_id)}",
        f"- **Report:** {_code(record.stix_id)}, version {_code(record.version.isoformat())}",
    ]
    if record.producer_name:
        source.append(f"- **Producer:** {escape(plain_text(record.producer_name, 200))}")
    if record.tlp is not None:
        source.append(f"- **TLP:** {record.tlp.value.replace('_', '+').upper()}")
    if found.texts:
        source.append("- **Criteria:** " + ", ".join(_code(c) for c in found.texts))
    if found.software_not_read:
        source.append(
            f"- **Not checked:** the report references {found.software_not_read} software "
            "object(s) that KNOTS does not read yet, so the criteria name no product and no "
            "product is checked. Add a `product:` criterion by hand."
        )
    if found.not_parsed:
        source.append(
            f"- **Not parsed:** {found.not_parsed} referenced software with a version range "
            "in free text; add its criterion by hand."
        )
    lines.append("\n".join(source))
    return "\n\n".join(lines)[:MAX_DESCRIPTION]


def changed_fields(before: CtiReportRecord, after: CtiReportRecord) -> list[str]:
    """The content fields (JSON names) whose values differ, sorted."""
    old = before.model_dump(mode="json", by_alias=True)
    new = after.model_dump(mode="json", by_alias=True)
    return sorted(
        k for k in set(old) | set(new) if k not in NOT_CONTENT and old.get(k) != new.get(k)
    )


def advisory_collections(
    instances: Sequence[Mapping[str, str]],
) -> dict[str, frozenset[str]]:
    """``instanceId`` to the ids of ``advisoryCollections`` (comma separated), of the
    instance attributes given; an instance without either names none."""
    found: dict[str, frozenset[str]] = {}
    for attributes in instances:
        instance_id = attributes.get("instanceId", "").strip()
        listed = attributes.get("advisoryCollections", "")
        ids = frozenset(c.strip() for c in listed.split(",") if c.strip())
        if instance_id and ids:
            found[instance_id] = found.get(instance_id, frozenset()) | ids
    return found
