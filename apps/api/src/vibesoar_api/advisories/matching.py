"""Advisory criteria and how they match the inventory. Pure functions, no database.

A criterion is one short string, stored in ``advisory_applicability.criteria``:

``CVE-2026-1234``
    Hosts with a ``has_vulnerability`` edge to ``vulnerability:cve-2026-1234``, or that
    list the CVE in their ``cves`` attribute.
``service:AA-1042``
    That service, and every host of its instances.
``tag:vpn-gateway``
    Hosts and services whose ``tags`` attribute holds the tag.
``product:<name>`` with an optional ``<op> <version>`` (``<``, ``<=``, ``=``, ``>=``, ``>``)
    Hosts that run the product: their ``os`` (spaces as dashes, so ``windows-server-2022``)
    compared with ``osVersion``, or an entry of their ``software`` attribute, either
    ``{"name": "7-Zip", "version": "24.07"}`` items or a ``{name: version}`` object.
    Names compare case-insensitively; versions compare part by part, numbers as numbers.

The criteria of an advisory are the stored ones, or else the criteria written in its
title and description (for example ``product:7-zip < 24.09`` in the advisory text).
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum

MAX_CRITERIA = 50
MAX_HOSTS = 1000
MAX_SERVICES = 200


class Kind(StrEnum):
    CVE = "cve"
    SERVICE = "service"
    TAG = "tag"
    PRODUCT = "product"


_CVE = r"CVE-\d{4}-\d{4,7}"
_SERVICE = r"service:AA-\d{4}"
_TAG = r"tag:[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
_PRODUCT = (
    r"product:[A-Za-z0-9][A-Za-z0-9._+-]{0,99}"
    r"(?:\s*(?:<=|>=|<|>|=)\s*\d[A-Za-z0-9._-]{0,49})?"
)
CRITERION_RE = re.compile(rf"\b(?:{_CVE}|{_SERVICE}|{_TAG}|{_PRODUCT})", re.IGNORECASE)
_PRODUCT_RE = re.compile(
    r"^product:(?P<name>[A-Za-z0-9][A-Za-z0-9._+-]{0,99})"
    r"(?:\s*(?P<op><=|>=|<|>|=)\s*(?P<version>\d[A-Za-z0-9._-]{0,49}))?$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Criterion:
    kind: Kind
    value: str
    """CVE id (upper case), service id, tag or product name (lower case)."""
    op: str | None = None
    version: str | None = None

    @property
    def text(self) -> str:
        if self.kind is Kind.CVE:
            return self.value
        if self.op is None or self.version is None:
            return f"{self.kind.value}:{self.value}"
        return f"product:{self.value} {self.op} {self.version}"


def parse(text: str) -> Criterion | None:
    """One criterion, or ``None`` if ``text`` is not one."""
    raw = text.strip()
    if re.fullmatch(_CVE, raw, re.IGNORECASE):
        return Criterion(Kind.CVE, raw.upper())
    if re.fullmatch(_SERVICE, raw, re.IGNORECASE):
        return Criterion(Kind.SERVICE, raw.split(":", 1)[1].upper())
    if re.fullmatch(_TAG, raw, re.IGNORECASE):
        return Criterion(Kind.TAG, raw.split(":", 1)[1].lower())
    match = _PRODUCT_RE.match(raw)
    if match is None:
        return None
    return Criterion(Kind.PRODUCT, match["name"].lower(), op=match["op"], version=match["version"])


def extract(*texts: str) -> list[Criterion]:
    """The criteria written in free text (title, description), in order, without repeats."""
    found: list[Criterion] = []
    for text in texts:
        for match in CRITERION_RE.finditer(text):
            criterion = parse(match.group(0))
            if criterion is not None and criterion not in found:
                found.append(criterion)
    return found[:MAX_CRITERIA]


def _version_key(version: str) -> tuple[tuple[int, int | str], ...]:
    parts = re.findall(r"\d+|[A-Za-z]+", version)
    return tuple((0, int(p)) if p.isdigit() else (1, p.lower()) for p in parts)


def version_matches(actual: str | None, op: str | None, wanted: str | None) -> bool:
    """True when ``actual`` satisfies ``op wanted``; any version without an operator."""
    if op is None or wanted is None:
        return True
    if actual is None or not actual.strip():
        return False
    a, w = _version_key(actual), _version_key(wanted)
    return {
        "<": a < w,
        "<=": a <= w,
        "=": a == w,
        ">=": a >= w,
        ">": a > w,
    }[op]


def _norm(name: str) -> str:
    return "-".join(name.lower().split())


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def installed(attributes: Mapping[str, object]) -> list[tuple[str, str | None]]:
    """``(product, version)`` pairs a host runs: its OS and its ``software``."""
    pairs: list[tuple[str, str | None]] = []
    os_name = _text(attributes.get("os"))
    if os_name:
        pairs.append((_norm(os_name), _text(attributes.get("osVersion"))))
    software = attributes.get("software")
    if isinstance(software, Mapping):
        for name, version in software.items():
            if isinstance(name, str):
                pairs.append((_norm(name), _text(version)))
    elif isinstance(software, list):
        for item in software:
            if isinstance(item, Mapping):
                name = _text(item.get("name"))
                if name:
                    pairs.append((_norm(name), _text(item.get("version"))))
    return pairs


def tags(attributes: Mapping[str, object]) -> set[str]:
    raw = attributes.get("tags")
    if not isinstance(raw, list):
        return set()
    return {t.lower() for t in raw if isinstance(t, str)}


def cves(attributes: Mapping[str, object]) -> set[str]:
    raw = attributes.get("cves")
    if not isinstance(raw, list):
        return set()
    return {c.upper() for c in raw if isinstance(c, str)}


@dataclass(frozen=True)
class Host:
    id: str
    attributes: Mapping[str, object]
    service_id: str | None
    """The service of its instance (``serviceInstanceId``), if the inventory knows it."""
    vulnerabilities: frozenset[str] = frozenset()
    """CVE ids of its ``has_vulnerability`` edges, upper case."""


@dataclass(frozen=True)
class ServiceFacts:
    id: str
    tags: frozenset[str] = frozenset()


@dataclass
class Result:
    host_ids: list[str] = field(default_factory=list)
    service_ids: list[str] = field(default_factory=list)
    truncated: bool = False


def _host_matches(criterion: Criterion, host: Host) -> bool:
    if criterion.kind is Kind.CVE:
        return criterion.value in host.vulnerabilities or criterion.value in cves(host.attributes)
    if criterion.kind is Kind.SERVICE:
        return host.service_id == criterion.value
    if criterion.kind is Kind.TAG:
        return criterion.value in tags(host.attributes)
    return any(
        name == criterion.value and version_matches(version, criterion.op, criterion.version)
        for name, version in installed(host.attributes)
    )


def match(
    criteria: Sequence[Criterion], hosts: Iterable[Host], services: Iterable[ServiceFacts]
) -> Result:
    """Hosts and services any criterion matches. A matched host adds its service."""
    host_ids: set[str] = set()
    service_ids: set[str] = set()
    known = {s.id: s for s in services}
    for criterion in criteria:
        if criterion.kind is Kind.SERVICE and criterion.value in known:
            service_ids.add(criterion.value)
        if criterion.kind is Kind.TAG:
            service_ids |= {s.id for s in known.values() if criterion.value in s.tags}
    for host in hosts:
        if any(_host_matches(c, host) for c in criteria):
            host_ids.add(host.id)
            if host.service_id is not None and host.service_id in known:
                service_ids.add(host.service_id)
    sorted_hosts, sorted_services = sorted(host_ids), sorted(service_ids)
    return Result(
        host_ids=sorted_hosts[:MAX_HOSTS],
        service_ids=sorted_services[:MAX_SERVICES],
        truncated=len(sorted_hosts) > MAX_HOSTS or len(sorted_services) > MAX_SERVICES,
    )
