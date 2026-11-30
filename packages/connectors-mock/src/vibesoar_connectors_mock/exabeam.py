"""The mock world's Exabeam New-Scale Security Operations Platform (FT-021).

Exabeam New-Scale Analytics (the successor of Exabeam Advanced Analytics) is the external
UEBA product KNOTS can take a second, named risk score from. This module models what KNOTS
touches of a bank's Exabeam tenant, in Exabeam's own shapes as its public API reference
documents them (``https://developers.exabeam.com/exabeam/reference``, OpenAPI 3.0.1), and
nothing else:

- **Authentication** (``get-access-token``): ``POST /auth/v1/token`` with a JSON body
  ``{"client_id", "client_secret", "grant_type": "client_credentials"}`` (the API key and
  its secret); the answer ``{"access_token", "token_type": "Bearer", "expires_in"}``. Tokens
  are good for 4 hours (``docs/api-keys``); ``400`` and ``401`` answer
  ``{"error", "error_description"}``.
- **Threat Center, search alerts** (``threat-center-search-alerts``):
  ``POST /threat-center/v1/search/alerts`` with ``SearchDetails`` (``filter``, ``fields``,
  ``startTime`` and ``endTime`` required; ``limit`` default 3000; ``orderBy`` default ``[]``);
  the answer ``SearchResultDetails`` (``timeStartedMillis``, ``timeCompletedMillis``,
  ``rows``, ``totalRows``). Each row is an ``AlertDto`` cut to the requested fields: the
  alert's ``riskScore`` and the ``rules`` behind it (``ruleId``, ``ruleName``,
  ``ruleReason``, ``riskScore``, ...), the ``users``, ``groupedbyKey`` and
  ``groupedbyValue`` (an alert grouped by ``User`` is about that user).
- **Threat Center, alert details** (``threat-center-get-alert-by-id``):
  ``GET /threat-center/v1/alerts/{alertId}``.
- **Threat Center, threat timeline** (``threat-center-get-threat-timeline-by-alert-id``):
  ``GET /threat-center/v1/threat-timeline/alerts/{id}?offset&limit`` (``limit`` default 10),
  the answer ``ThreatTimelinePage`` with ``paging`` (``next``, ``limit``, ``offset``,
  ``count``): Exabeam's documented offset paging.
- **Application health status** (``health-consumption-app-status``):
  ``GET /health-consumption/v1/health/appStatus`` (``startDate``, ``endDate`` optional, the
  past 30 days by default, at most 90), an array of ``AppHealthResponse``
  (``applicationName``, ``uptime``, ``majorOutageInSeconds``, ``partialOutageInSeconds``,
  ``date``): the connector's health request (a ``200`` is healthy, ``status_ok``).
- **Rate limits** (``docs/api-keys``): the authentication API 50 requests in 5 minutes,
  the public APIs 100 requests in 1 minute, each per client source IP address. Over a
  window the mock answers ``429`` with ``Retry-After`` (the seconds until the call fits).
- **Errors** of the Threat Center are ``ApiErrors`` (``{"errors": [{"code", "message"}]}``).

What the reference leaves open, and what the mock does (each one is a test, and the report
of FT-021 names them as unproven against a real tenant):

- the filter syntax: the reference's only example is ``caseId:null``. The mock understands
  ``<field>:<value>`` terms (``null``, a bare word or a double-quoted string) joined by
  `` AND ``, on the alert's scalar fields; anything else is ``400``;
- the window: an alert is in ``[startTime, endTime)`` by its ``creationTimestamp``;
- ``totalRows`` is "the total number of results returned from search": the mock answers the
  number of ``rows`` it returned, so a client cannot see that ``limit`` cut a search;
- times: the schema declares ``date-time`` (RFC 3339, with an offset); the reference's one
  example of an alert omits the offset. The mock sends UTC with ``Z``;
- unknown body fields, unknown ``fields`` and ``orderBy`` other than ``<field> ASC|DESC``
  are refused (``400``): a strict mock catches a client's mistake early.

The mock world serves it under ``/exabeam`` (a tenant's real base URL is
``https://api.<region>.exabeam.cloud``, for a Swiss bank ``api.ch.exabeam.cloud``). As for
every mocked product, a data route takes the tenant from ``X-Mock-World-Tenant`` (PROD
without it); the token route also exists per tenant by path
(``/exabeam/tenants/<tenant>/auth/v1/token``), because KNOTS' broker sends no custom header on
a token request and a token URL may carry no query.

**Data**: fictional only, the demo world's people (``vibesoar_connectors_mock.demo``) and its
documentation addresses and ``.example`` domains. The alerts tell the SEC-INC-48213 story as
an Exabeam tenant would see it (jmeier's failed sign-in from the attacker's address, the
first connection to the C2 domain through the proxy, the stealer on her own laptop), plus a
medium and a low score and an alert grouped by asset, which is nobody's user score.

Nothing here logs, and no error message carries a value of the request: codes and field
names only. The client secret is checked by the caller's lookup (the dev secrets on PROD,
the tenant's own on TEST) in constant time and is never kept.
"""

import hashlib
import hmac
import json
import math
import re
import secrets
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Final, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError

from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.remote.wire import (
    PROD_TENANT,
    TENANT_HEADER,
    token_ref,
    valid_tenant,
)
from vibesoar_contracts.base import JsonValue

EXABEAM_ID: Final = "exabeam"
"""The connector id of the product (``connectors/exabeam/``, ``capabilities/ueba/``)."""
PRODUCT: Final = "Exabeam New-Scale Security Operations Platform"
BASE: Final = "/exabeam"
"""Where the mock world serves the tenant (a real tenant: ``https://api.<region>.exabeam.cloud``)."""
TOKEN_PATH: Final = f"{BASE}/auth/v1/token"
SEARCH_ALERTS_PATH: Final = f"{BASE}/threat-center/v1/search/alerts"
ALERT_PREFIX: Final = f"{BASE}/threat-center/v1/alerts/"
TIMELINE_PREFIX: Final = f"{BASE}/threat-center/v1/threat-timeline/alerts/"
HEALTH_PATH: Final = f"{BASE}/health-consumption/v1/health/appStatus"
APPLICATIONS: Final = ("APIs", "Threat Center", "New-Scale Analytics")
"""The applications whose daily health the mock reports (the reference's examples name
``APIs`` and others)."""
TENANT_TOKEN_PREFIX: Final = f"{BASE}/tenants/"
TENANT_TOKEN_SUFFIX: Final = "/auth/v1/token"  # noqa: S105 - a path
CLIENT_ID: Final = "knots-ueba-reader"
"""The API key KNOTS reads with (an API key with the Threat Center read permission set only,
``docs/api-keys``: "limit API keys to only the required permissions"). Its secret is the
slot ``api-token``, ``exabeam/api-token`` in the dev secrets."""
SECRET_REF: Final = token_ref(EXABEAM_ID)
TOKEN_LIFETIME_SECONDS: Final = 4 * 3600
"""``docs/api-keys``: "Tokens are good for 4 hours"."""
DEFAULT_LIMIT: Final = 3000
"""``SearchDetails.limit``'s default; the reference names no maximum, the mock takes it as one."""
TIMELINE_DEFAULT_LIMIT: Final = 10
MAX_TIMELINE_LIMIT: Final = 100
MAX_BODY_BYTES: Final = 64 * 1024
MAX_HEALTH_DAYS: Final = 90
GRANT_TYPE: Final = "client_credentials"
NAMESPACE: Final = uuid.UUID("6f7c9a3e-2b14-4d8e-9a51-0c3e7b2d4f86")
"""For the alerts' deterministic UUIDs (a fictional namespace)."""


@dataclass(frozen=True)
class Window:
    calls: int
    seconds: float


AUTH_LIMIT: Final = Window(50, 300.0)
"""``docs/api-keys``: the authentication API, 50 requests in 5 minutes per client source IP."""
PUBLIC_LIMIT: Final = Window(100, 60.0)
"""``docs/api-keys``: the public APIs, 100 requests in 1 minute per client source IP."""

Priority = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNDEFINED"]
Clock = Callable[[], datetime]
Monotonic = Callable[[], float]
SecretLookup = Callable[[str], Awaitable[str | None]]
"""The expected client secret of a tenant's API key, or ``None`` (an unknown tenant)."""


def _utcnow() -> datetime:
    return datetime.now(UTC)


def iso(moment: datetime) -> str:
    """RFC 3339 in UTC with milliseconds and ``Z``, as the schema's ``date-time``."""
    return (
        moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"
    )


@dataclass(frozen=True)
class Rule:
    """One triggered rule of an alert (``RuleDto``): an anomaly behind the score."""

    rule_id: str
    name: str
    reason: str
    risk_score: int
    rule_type: str = "rule_sequence"
    source: str = "AA"
    at: datetime | None = None

    def dto(self) -> dict[str, JsonValue]:
        found: dict[str, JsonValue] = {
            "ruleSource": self.source,
            "ruleId": self.rule_id,
            "ruleName": self.name,
            "ruleReason": self.reason,
            "ruleSeverity": str(self.risk_score),
            "ruleType": self.rule_type,
            "riskScore": self.risk_score,
            "baseRiskScore": self.risk_score,
        }
        if self.at is not None:
            found["approxLogTime"] = iso(self.at)
        return found


@dataclass(frozen=True)
class Mitre:
    tactic_key: str
    tactic: str
    technique_key: str
    technique: str

    def dto(self) -> dict[str, JsonValue]:
        return {
            "tacticKey": self.tactic_key,
            "tactic": self.tactic,
            "techniqueKey": self.technique_key,
            "technique": self.technique,
        }


@dataclass(frozen=True)
class Alert:
    """One Threat Center alert (``AlertDto``) of the tenant."""

    key: str
    """A stable name in this module; the alert's UUID is derived from it."""
    name: str
    description: str
    created_at: datetime
    priority: Priority
    rules: tuple[Rule, ...]
    grouped_by: tuple[str, str]
    users: tuple[str, ...] = ()
    src_hosts: tuple[str, ...] = ()
    src_ips: tuple[str, ...] = ()
    dest_hosts: tuple[str, ...] = ()
    dest_ips: tuple[str, ...] = ()
    use_cases: tuple[str, ...] = ()
    mitres: tuple[Mitre, ...] = ()
    case_id: str | None = None
    status: Literal["READ", "UNREAD"] = "UNREAD"

    @property
    def alert_id(self) -> str:
        return str(uuid.uuid5(NAMESPACE, self.key))

    @property
    def risk_score(self) -> int:
        """The alert's score: the sum of its rules' scores, at most 100 (the reference's
        example: rules of 40 each, an alert of 77, so the product caps and weighs; the mock
        sums and caps)."""
        return min(100, sum(rule.risk_score for rule in self.rules))

    def dto(self) -> dict[str, JsonValue]:
        """Every field of ``AlertDto`` this alert has, in the reference's order."""
        created = iso(self.created_at)
        found: dict[str, JsonValue] = {
            "creationTimestamp": created,
            "alertId": self.alert_id,
            "caseId": self.case_id,
            "approxLogTime": created,
            "creationBy": "system",
            "alertDescription": self.description,
            "lastModifiedBy": "system",
            "lastModifiedTimestamp": created,
            "mitres": [m.dto() for m in self.mitres],
            "alertName": self.name,
            "priority": self.priority,
            "riskScore": self.risk_score,
            "status": self.status,
            "tags": ["tag_analytics"],
            "useCases": list(self.use_cases),
            "products": ["NG Analytics"],
            "vendors": ["Exabeam"],
            "srcHosts": list(self.src_hosts),
            "srcIps": list(self.src_ips),
            "destHosts": list(self.dest_hosts),
            "destIps": list(self.dest_ips),
            "users": list(self.users),
            "groupedbyKey": self.grouped_by[0],
            "groupedbyValue": self.grouped_by[1],
            "ingestTimestamp": created,
            "srcEndpoints": [
                {"ip": ip, "host": host}
                for ip, host in zip(self.src_ips, self.src_hosts, strict=False)
            ],
            "destEndpoints": [
                {"ip": ip, "host": host}
                for ip, host in zip(self.dest_ips, self.dest_hosts, strict=False)
            ],
            "groupingRuleId": f"detection-created-{self.grouped_by[0].lower()}",
            "rules": [rule.dto() for rule in self.rules],
            "alertStatus": self.status,
        }
        return found


ALERT_FIELDS: Final = tuple(
    Alert("x", "x", "x", datetime(2026, 1, 1, tzinfo=UTC), "LOW", (), ("User", "x")).dto()
)
"""The fields a search may ask for (``AlertDto``'s properties)."""
SCALAR_FIELDS: Final = frozenset(
    {
        "creationTimestamp",
        "alertId",
        "caseId",
        "approxLogTime",
        "creationBy",
        "alertDescription",
        "lastModifiedBy",
        "lastModifiedTimestamp",
        "alertName",
        "priority",
        "riskScore",
        "status",
        "groupedbyKey",
        "groupedbyValue",
        "ingestTimestamp",
        "groupingRuleId",
        "alertStatus",
    }
)
"""The fields a filter term and an ``orderBy`` may name."""

_CREDENTIALS = ("Compromised Credentials", "Abnormal Authentication & Access")
_VALID_ACCOUNTS = Mitre("TA0001", "Initial Access", "T1078", "Valid Accounts")
_WEB_PROTOCOLS = Mitre("TA0011", "Command and Control", "T1071", "Application Layer Protocol")
_PROXY = Mitre("TA0011", "Command and Control", "T1090", "Proxy")
_CREDENTIAL_STORES = Mitre(
    "TA0006", "Credential Access", "T1555", "Credentials from Password Stores"
)
_FILE_SHARES = Mitre("TA0009", "Collection", "T1039", "Data from Network Shared Drive")


def seed_alerts(anchor: datetime) -> tuple[Alert, ...]:
    """The tenant's alerts, at fixed offsets before ``anchor`` (the world's clock when the
    tenant was made): fictional, the demo world's people and addresses only."""

    def ago(hours: float) -> datetime:
        return (anchor - timedelta(hours=hours)).replace(microsecond=0)

    jmeier, rhuber, msteiner = "jmeier", "rhuber", "msteiner"
    return (
        Alert(
            key="sec-inc-48213-jmeier",
            name="Multiple Anomalies",
            description="Multiple anomalies detected for user",
            created_at=ago(30),
            priority="HIGH",
            grouped_by=("User", jmeier),
            users=(jmeier,),
            src_hosts=(demo.LAPTOP_NAME.lower(),),
            src_ips=(demo.LAPTOP_IP,),
            dest_hosts=(demo.C2_DOMAIN,),
            dest_ips=(demo.C2_IP,),
            use_cases=(*_CREDENTIALS, "Malware"),
            mitres=(_VALID_ACCOUNTS, _PROXY, _WEB_PROTOCOLS, _CREDENTIAL_STORES),
            rules=(
                Rule(
                    "FL-UA-F-ext",
                    "Failed sign-in from an address never seen for this user",
                    f"Failed sign-in for {demo.upn(jmeier)} from {demo.ATTACKER_SIGNIN_IP}, "
                    "an address never seen for the user",
                    20,
                    at=ago(31),
                ),
                Rule(
                    "WEB-UD-F",
                    "First connection to this domain for the user's peer group",
                    f"First connection to {demo.C2_DOMAIN} through {demo.PROXY_NAME} "
                    "for the peer group Finance ZH",
                    15,
                    at=ago(30.5),
                ),
                Rule(
                    "EPA-UH-AV",
                    "Malware alert on the user's own asset",
                    f"Credential stealer {demo.MALWARE_FAMILY} on {demo.LAPTOP_NAME}, "
                    "the user's own asset",
                    26,
                    rule_type="rule_alert",
                    at=ago(30),
                ),
            ),
        ),
        Alert(
            key="finance-share-rhuber",
            name="Abnormal File Access",
            description="Abnormal access to a file share for user",
            created_at=ago(52),
            priority="MEDIUM",
            grouped_by=("User", rhuber),
            users=(rhuber,),
            src_hosts=("laptop-zh-0388",),
            src_ips=(demo.LAPTOP_2_IP,),
            dest_hosts=(demo.FILE_SERVER_NAME.lower(),),
            dest_ips=(demo.FILE_SERVER_IP,),
            use_cases=("Data Access Abuse",),
            mitres=(_FILE_SHARES,),
            rules=(
                Rule(
                    "FA-UZ-F",
                    "Abnormal number of files read on a share for this user",
                    f"Abnormal number (412) of files read on {demo.FILE_SERVER_NAME} "
                    "share finance for the user",
                    25,
                    at=ago(52.5),
                ),
                Rule(
                    "FA-UTi-A",
                    "File access at an abnormal time for this user",
                    "File access at 22:40 Zurich time, outside the user's usual hours",
                    10,
                    at=ago(52.2),
                ),
            ),
        ),
        Alert(
            key="new-asset-msteiner",
            name="First Access to an Asset",
            description="First access to an asset for user",
            created_at=ago(75),
            priority="LOW",
            grouped_by=("User", msteiner),
            users=(msteiner,),
            dest_hosts=(demo.FIREWALL_NAME,),
            use_cases=("Abnormal Authentication & Access",),
            rules=(
                Rule(
                    "AS-UA-F",
                    "First access to this asset for the user",
                    f"First interactive access to {demo.FIREWALL_NAME} for the user",
                    12,
                    at=ago(75),
                ),
            ),
        ),
        Alert(
            key="laptop-zh-0412-asset",
            name="Malware on Asset",
            description="Malware detected on asset",
            created_at=ago(29),
            priority="HIGH",
            grouped_by=("Asset", demo.LAPTOP_NAME.lower()),
            src_hosts=(demo.LAPTOP_NAME.lower(),),
            src_ips=(demo.LAPTOP_IP,),
            use_cases=("Malware",),
            rules=(
                Rule(
                    "EPA-AH-AV",
                    "Malware alert on this asset",
                    f"Credential stealer {demo.MALWARE_FAMILY} on {demo.LAPTOP_NAME}",
                    40,
                    rule_type="rule_alert",
                    at=ago(29),
                ),
            ),
        ),
    )


class _Exabeam(BaseModel):
    """Exabeam's own bodies: unknown fields refused, inputs never echoed."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class TokenRequest(_Exabeam):
    client_id: str = Field(min_length=1, max_length=200)
    client_secret: str = Field(min_length=1, max_length=1024)
    grant_type: str = Field(max_length=64)


class SearchDetails(_Exabeam):
    """``SearchDetails`` of ``POST /threat-center/v1/search/alerts``."""

    filter: str = Field(max_length=4096)
    fields: list[str] = Field(min_length=1, max_length=64)
    start_time: AwareDatetime = Field(alias="startTime")
    end_time: AwareDatetime = Field(alias="endTime")
    limit: int = Field(default=DEFAULT_LIMIT, ge=1, le=DEFAULT_LIMIT)
    order_by: list[str] = Field(default_factory=list, alias="orderBy", max_length=8)


_TERM = re.compile(
    r'^(?P<field>[A-Za-z]{1,64}):(?:"(?P<quoted>[^"\\]{0,256})"|(?P<bare>[^\s"]{1,256}))$'
)
_ORDER = re.compile(r"^(?P<field>[A-Za-z]{1,64}) (?P<direction>ASC|DESC)$")


class SearchError(ValueError):
    """A search the mock refuses (``400``): the message is a code, never a value."""


Term = tuple[str, str | None]


def parse_filter(text: str) -> list[Term]:
    """``<field>:<value>`` terms joined by `` AND ``; ``null`` is the absent value."""
    terms: list[Term] = []
    for part in text.split(" AND "):
        found = _TERM.fullmatch(part.strip())
        if found is None or found["field"] not in SCALAR_FIELDS:
            raise SearchError("filter_invalid")
        quoted, bare = found["quoted"], found["bare"]
        value = quoted if quoted is not None else (None if bare == "null" else bare)
        terms.append((found["field"], value))
    return terms


def _matches(row: Mapping[str, JsonValue], terms: Sequence[Term]) -> bool:
    for name, value in terms:
        have = row.get(name)
        if value is None:
            if have is not None:
                return False
        elif have is None or str(have).lower() != value.lower():
            return False
    return True


def _order(order_by: Sequence[str]) -> list[tuple[str, bool]]:
    found: list[tuple[str, bool]] = []
    for entry in order_by:
        match = _ORDER.fullmatch(entry)
        if match is None or match["field"] not in SCALAR_FIELDS:
            raise SearchError("order_by_invalid")
        found.append((match["field"], match["direction"] == "DESC"))
    return found


def _by(name: str) -> Callable[[Mapping[str, JsonValue]], tuple[int, str, float]]:
    def key(row: Mapping[str, JsonValue]) -> tuple[int, str, float]:
        return _sort_key(row.get(name))

    return key


def _sort_key(value: JsonValue) -> tuple[int, str, float]:
    if value is None:
        return (0, "", 0.0)
    if isinstance(value, int | float) and not isinstance(value, bool):
        return (1, "", float(value))
    return (2, str(value), 0.0)


@dataclass
class ExabeamTenant:
    """One tenant's alerts and its live access tokens."""

    anchor: datetime
    alerts: tuple[Alert, ...] = ()
    _tokens: dict[str, datetime] = field(default_factory=dict, repr=False)
    _injected: list[tuple[datetime, dict[str, JsonValue]]] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        if not self.alerts:
            self.alerts = seed_alerts(self.anchor)

    def issue_token(self, now: datetime) -> tuple[str, int]:
        token = secrets.token_urlsafe(32)
        self._tokens[_digest(token)] = now + timedelta(seconds=TOKEN_LIFETIME_SECONDS)
        return token, TOKEN_LIFETIME_SECONDS

    def has_token(self, presented: str, now: datetime) -> bool:
        expires = self._tokens.get(_digest(presented))
        return expires is not None and now < expires

    def issued(self) -> int:
        return len(self._tokens)

    def inject(self, alert_id: str, at: datetime, fields: Mapping[str, JsonValue]) -> str:
        """An alert planted by the mock world's admin API (a canary, a scenario): the
        ``AlertDto`` fields given, with its id and creation time. ``ValueError`` for an
        unknown field or an id the tenant holds already."""
        if any(name not in ALERT_FIELDS for name in fields):
            msg = "an injected alert names AlertDto fields only"
            raise ValueError(msg)
        if any(row["alertId"] == alert_id for _, row in self._rows()):
            msg = "the alert id exists already"
            raise ValueError(msg)
        row: dict[str, JsonValue] = {name: None for name in ALERT_FIELDS}
        row.update({"rules": [], "users": [], "useCases": [], "mitres": []})
        row.update(fields)
        row["alertId"] = alert_id
        row["creationTimestamp"] = iso(at)
        self._injected.append((at, row))
        return alert_id

    def _rows(self) -> list[tuple[datetime, dict[str, JsonValue]]]:
        return [(a.created_at, a.dto()) for a in self.alerts] + list(self._injected)

    def search(self, details: SearchDetails) -> list[dict[str, JsonValue]]:
        wanted = details.fields
        if wanted != ["*"] and any(name not in ALERT_FIELDS for name in wanted):
            raise SearchError("fields_invalid")
        terms = parse_filter(details.filter)
        order = _order(details.order_by)
        if details.end_time <= details.start_time:
            raise SearchError("window_invalid")
        rows = [
            dict(row)
            for at, row in self._rows()
            if details.start_time <= at < details.end_time and _matches(row, terms)
        ]
        for name, descending in reversed(order):
            rows.sort(key=_by(name), reverse=descending)
        if wanted != ["*"]:
            rows = [{name: row[name] for name in wanted} for row in rows]
        return rows[: details.limit]

    def alert(self, alert_id: str) -> dict[str, JsonValue] | None:
        return next((a.dto() for a in self.alerts if a.alert_id == alert_id), None)

    def timeline(self, alert_id: str, offset: int, limit: int) -> dict[str, JsonValue] | None:
        """The alert's threat timeline (``ThreatTimelinePage``): the alert, then one
        ``DETECTION`` per triggered rule, in time order."""
        alert = next((a for a in self.alerts if a.alert_id == alert_id), None)
        if alert is None:
            return None
        elements: list[JsonValue] = [
            {
                "elementTimestamp": iso(alert.created_at),
                "type": "ALERT",
                "alertCaseDetectionDto": {
                    "type": "ALERT",
                    "creationBy": "system",
                    "timestamp": iso(alert.created_at),
                    "id": alert.alert_id,
                },
            }
        ]
        for index, rule in enumerate(sorted(alert.rules, key=lambda r: r.at or alert.created_at)):
            at = iso(rule.at or alert.created_at)
            elements.append(
                {
                    "elementTimestamp": at,
                    "type": "DETECTION",
                    "alertCaseDetectionDto": {
                        "type": "DETECTION",
                        "name": rule.name,
                        "detectionId": str(uuid.uuid5(NAMESPACE, f"{alert.key}/{index}")),
                        "alertId": alert.alert_id,
                        "riskScore": rule.risk_score,
                        "detectionTriggerTimestamp": at,
                        "user": alert.users[0] if alert.users else None,
                        "rules": [rule.dto()],
                    },
                }
            )
        page = elements[offset : offset + limit]
        return {
            "threatTimelines": page,
            "paging": {
                "next": offset + limit < len(elements),
                "limit": limit,
                "offset": offset,
                "count": len(elements),
            },
        }


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class Answer:
    status: int
    body: JsonValue
    headers: Mapping[str, str] = field(default_factory=dict)


def api_errors(status: int, code: str, message: str) -> Answer:
    return Answer(status, {"errors": [{"code": code, "message": message}]})


def token_error(status: int, error: str, description: str) -> Answer:
    return Answer(status, {"error": error, "error_description": description})


class _Throttle:
    """Sliding windows per client source IP (``docs/api-keys``)."""

    def __init__(self, window: Window, clock: Monotonic) -> None:
        self._window = window
        self._clock = clock
        self._calls: dict[str, list[float]] = {}

    def wait(self, client: str) -> int:
        """``0`` and the call counted, or the whole seconds until it fits (not counted)."""
        now = self._clock()
        calls = [t for t in self._calls.get(client, []) if t > now - self._window.seconds]
        if len(calls) >= self._window.calls:
            self._calls[client] = calls
            return max(1, math.ceil(calls[0] + self._window.seconds - now))
        calls.append(now)
        self._calls[client] = calls
        return 0


def tenant_token_path(tenant: str) -> str:
    """The token route of one tenant by path (the broker sends no custom header there)."""
    if not valid_tenant(tenant):
        msg = "invalid tenant id"
        raise ValueError(msg)
    return f"{TENANT_TOKEN_PREFIX}{tenant}{TENANT_TOKEN_SUFFIX}"


def token_tenant(path: str) -> str | None:
    """The tenant of a tenant-scoped token path, or ``None`` for any other path."""
    if not (path.startswith(TENANT_TOKEN_PREFIX) and path.endswith(TENANT_TOKEN_SUFFIX)):
        return None
    tenant = path[len(TENANT_TOKEN_PREFIX) : -len(TENANT_TOKEN_SUFFIX)]
    return tenant if valid_tenant(tenant) else None


def is_exabeam(path: str) -> bool:
    return path == BASE or path.startswith(f"{BASE}/")


class ExabeamService:
    """Every tenant's Exabeam, and the routes of ``/exabeam`` (one per mock world).

    ``secret_of(tenant)`` is the expected client secret of the tenant's API key (the dev
    secrets' ``exabeam/api-token`` on PROD, the tenant's own on TEST) or ``None`` for a
    tenant that does not exist; ``known(tenant)`` says whether the mock world has it.
    """

    def __init__(
        self,
        secret_of: SecretLookup,
        *,
        clock: Clock = _utcnow,
        monotonic: Monotonic | None = None,
    ) -> None:
        import time

        self._secret_of = secret_of
        self._clock = clock
        ticks = monotonic or time.monotonic
        self._auth = _Throttle(AUTH_LIMIT, ticks)
        self._public = _Throttle(PUBLIC_LIMIT, ticks)
        self._tenants: dict[str, ExabeamTenant] = {}

    def tenant(self, name: str) -> ExabeamTenant:
        """The tenant's model, made with the world's clock at first use."""
        found = self._tenants.get(name)
        if found is None:
            found = self._tenants[name] = ExabeamTenant(anchor=self._clock())
        return found

    def drop(self, name: str) -> None:
        self._tenants.pop(name, None)

    async def handle(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        *,
        client: str,
        query: Mapping[str, str] | None = None,
    ) -> Answer:
        """One request to ``/exabeam``: the throttle, the credential, then the route."""
        scoped = token_tenant(path)
        if path == TOKEN_PATH or scoped is not None:
            if method != "POST":
                return api_errors(405, "405", "method not allowed")
            wait = self._auth.wait(client)
            if wait:
                return _too_many(wait)
            header_tenant = _tenant_of(headers)
            if header_tenant is None or (
                scoped is not None
                and TENANT_HEADER.lower() in _lower(headers)
                and scoped != header_tenant
            ):
                return token_error(400, "invalid_request", "invalid tenant")
            return await self._token(scoped or header_tenant, headers, body)
        wait = self._public.wait(client)
        if wait:
            return _too_many(wait)
        tenant_name = _tenant_of(headers)
        if tenant_name is None:
            return api_errors(400, "400", "invalid tenant header")
        presented = _bearer(headers)
        tenant = self._tenants.get(tenant_name)
        if presented is None or tenant is None or not tenant.has_token(presented, self._clock()):
            return api_errors(401, "401", "Unauthorized")
        if path == SEARCH_ALERTS_PATH:
            if method != "POST":
                return api_errors(405, "405", "method not allowed")
            return self._search(tenant, body)
        if path.startswith(ALERT_PREFIX) and method == "GET":
            found = tenant.alert(path[len(ALERT_PREFIX) :])
            return Answer(200, found) if found is not None else api_errors(404, "404", "Not Found")
        if path == HEALTH_PATH and method == "GET":
            return self._health(query or {})
        if path.startswith(TIMELINE_PREFIX) and method == "GET":
            return self._timeline(tenant, path[len(TIMELINE_PREFIX) :], query or {})
        return api_errors(404, "404", "Not Found")

    async def _token(self, tenant_name: str, headers: Mapping[str, str], body: bytes) -> Answer:
        if not _lower(headers).get("content-type", "").startswith("application/json"):
            return token_error(400, "invalid_request", "the body is application/json")
        try:
            request = TokenRequest.model_validate_json(body)
        except ValidationError:
            return token_error(400, "invalid_request", "client_id, client_secret, grant_type")
        if request.grant_type != GRANT_TYPE:
            return token_error(400, "invalid_request", "grant_type is client_credentials")
        expected = await self._secret_of(tenant_name)
        same_id = hmac.compare_digest(request.client_id.encode(), CLIENT_ID.encode())
        same_secret = expected is not None and hmac.compare_digest(
            request.client_secret.encode(), expected.encode()
        )
        if not (same_id and same_secret):
            return token_error(401, "invalid_client", "Unauthorized")
        token, lifetime = self.tenant(tenant_name).issue_token(self._clock())
        return Answer(200, {"access_token": token, "token_type": "Bearer", "expires_in": lifetime})

    def _search(self, tenant: ExabeamTenant, body: bytes) -> Answer:
        if len(body) > MAX_BODY_BYTES:
            return api_errors(400, "400", "Bad Request")
        started = self._clock()
        try:
            details = SearchDetails.model_validate_json(body)
            rows = tenant.search(details)
        except ValidationError as error:
            fields = sorted({".".join(str(p) for p in e["loc"]) for e in error.errors()})
            return api_errors(400, "400", "invalid fields: " + ", ".join(fields))
        except SearchError as error:
            return api_errors(400, "400", str(error))
        completed = self._clock()
        millis = int(started.timestamp() * 1000)
        return Answer(
            200,
            {
                "timeStartedMillis": millis,
                "timeCompletedMillis": max(millis, int(completed.timestamp() * 1000)),
                "rows": list[JsonValue](rows),
                "totalRows": len(rows),
            },
        )

    def _health(self, query: Mapping[str, str]) -> Answer:
        """Each application's uptime per day, up to the previous day (all up in the mock)."""
        today = self._clock().date()
        try:
            end = date.fromisoformat(query["endDate"]) if "endDate" in query else today
            start = (
                date.fromisoformat(query["startDate"])
                if "startDate" in query
                else end - timedelta(days=30)
            )
        except ValueError:
            return api_errors(400, "400", "startDate and endDate are ISO-8601 dates")
        if start > end or (end - start).days > MAX_HEALTH_DAYS:
            return api_errors(400, "400", "at most 90 days")
        days = [start + timedelta(days=n) for n in range((min(end, today) - start).days + 1)]
        rows: list[JsonValue] = [
            {
                "applicationName": name,
                "uptime": 1.0,
                "majorOutageInSeconds": 0,
                "partialOutageInSeconds": 0,
                "date": f"{day.isoformat()} 00:00:00 UTC",
            }
            for day in days
            if day < today
            for name in APPLICATIONS
        ]
        return Answer(200, rows)

    def _timeline(self, tenant: ExabeamTenant, alert_id: str, query: Mapping[str, str]) -> Answer:
        try:
            offset = int(query.get("offset", "0"))
            limit = int(query.get("limit", str(TIMELINE_DEFAULT_LIMIT)))
        except ValueError:
            return api_errors(400, "400", "offset and limit are integers")
        if offset < 0 or not 1 <= limit <= MAX_TIMELINE_LIMIT:
            return api_errors(400, "400", "offset or limit out of range")
        page = tenant.timeline(alert_id, offset, limit)
        return Answer(200, page) if page is not None else api_errors(404, "404", "Not Found")


def _too_many(wait: int) -> Answer:
    answer = api_errors(429, "429", "Too Many Requests")
    return Answer(answer.status, answer.body, {"Retry-After": str(wait)})


def _lower(headers: Mapping[str, str]) -> dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


def _tenant_of(headers: Mapping[str, str]) -> str | None:
    tenant = _lower(headers).get(TENANT_HEADER.lower(), PROD_TENANT)
    return tenant if valid_tenant(tenant) else None


def _bearer(headers: Mapping[str, str]) -> str | None:
    scheme, _, presented = _lower(headers).get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not presented.strip():
        return None
    return presented.strip()


def search_body(since: datetime, until: datetime, *, limit: int, fields: Sequence[str]) -> bytes:
    """A search body as the connector definition renders it (for tests)."""
    return json.dumps(
        {
            "filter": 'groupedbyKey:"User"',
            "fields": list(fields),
            "startTime": iso(since),
            "endTime": iso(until),
            "limit": limit,
            "orderBy": ["creationTimestamp ASC"],
        }
    ).encode()


__all__ = [
    "ALERT_FIELDS",
    "AUTH_LIMIT",
    "BASE",
    "CLIENT_ID",
    "EXABEAM_ID",
    "HEALTH_PATH",
    "PRODUCT",
    "PUBLIC_LIMIT",
    "SEARCH_ALERTS_PATH",
    "SECRET_REF",
    "TOKEN_LIFETIME_SECONDS",
    "TOKEN_PATH",
    "Alert",
    "Answer",
    "ExabeamService",
    "ExabeamTenant",
    "Rule",
    "SearchDetails",
    "SearchError",
    "is_exabeam",
    "iso",
    "parse_filter",
    "search_body",
    "seed_alerts",
    "tenant_token_path",
    "token_tenant",
]
