import pytest

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ContextSectionKind, EntityKind
from vibesoar_worker.enrichment.store import text_candidates
from vibesoar_worker.enrichment.subjects import MAX_PER_KIND, Subjects, looked_up, normalise

SHA = "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("device:LAPTOP-ZH-0412", "device:laptop-zh-0412"),
        ("user:jmeier", "user:jmeier"),
        ("user:JMeier@privatbank.example", "user:jmeier"),
        ("user:PRIVATBANK\\jmeier", "user:jmeier"),
        (f"file:{SHA.upper()}", f"file:{SHA}"),
        ("mail:7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13", "mail:7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13"),
        ("ip:203.0.113.47", "ip:203.0.113.47"),
    ],
)
def test_normalise_accepts_tracked_ids(raw: str, expected: str) -> None:
    assert normalise(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        pytest.param("laptop-zh-0412", id="no kind"),
        pytest.param("firewall_rule:fw-zh-01-88", id="not a subject kind"),
        "file:not-a-hash",
        "file:" + "a" * 63,
        "user:1nvalid",
        "device:../etc/passwd",
        "device:with space",
        "ip:not an ip",
        "user:'; DROP TABLE tickets; --",
    ],
)
def test_normalise_rejects_everything_else(raw: str) -> None:
    assert normalise(raw) is None


def test_subjects_deduplicate_keep_order_and_cap_each_kind() -> None:
    devices = [f"device:host-{i:02d}" for i in range(MAX_PER_KIND + 5)]
    subjects = Subjects(["user:jmeier", "user:jmeier@privatbank.example", *devices])

    assert subjects.ids(EntityKind.USER) == ["user:jmeier"]
    assert subjects.keys(EntityKind.USER) == ["jmeier"]
    assert subjects.ids(EntityKind.DEVICE) == devices[:MAX_PER_KIND]
    assert not subjects.add("device:host-99"), "the cap holds after construction too"
    assert not subjects.add("user:jmeier"), "duplicates are not new"


def test_device_ip_prefers_the_stronger_source_and_ignores_garbage() -> None:
    subjects = Subjects(["device:laptop-zh-0412"])
    subjects.set_device_ip("device:laptop-zh-0412", "192.0.2.99", prefer=False)
    subjects.set_device_ip("device:laptop-zh-0412", "192.0.2.45", prefer=True)
    subjects.set_device_ip("device:laptop-zh-0412", "192.0.2.77", prefer=False)
    subjects.set_device_ip("device:laptop-zh-0412", "$(reboot)", prefer=True)
    assert subjects.device_ips == {"device:laptop-zh-0412": "192.0.2.45"}


def test_text_candidates_find_ids_hostnames_and_mail_addresses() -> None:
    explicit, aliases = text_candidates(
        "Malware on LAPTOP-ZH-0412 (rule #88, FW-REQ-31402).",
        "Reported by jmeier@privatbank.example; see device:fs-zh01.",
    )
    assert explicit == ["device:fs-zh01"]
    assert "device:laptop-zh-0412" in aliases
    assert "device:fw-req-31402" in aliases, "only a candidate: the graph decides"
    assert "user:jmeier@privatbank.example" in aliases
    assert not any(alias.startswith("device:privatbank") for alias in aliases)


K = ContextSectionKind
WEB01, WEB02 = "device:ebk-zh-web01", "device:ebk-zh-web02"


@pytest.mark.parametrize(
    ("kind", "data", "expected"),
    [
        pytest.param(
            K.ENDPOINT,
            {"devices": [{"deviceId": WEB01, "isolated": False}], "notFound": [WEB02]},
            [WEB01, WEB02],
            id="SEC-INC-48243 endpoint: its two web servers, nothing else",
        ),
        pytest.param(
            K.NETWORK,
            {
                "nac": [{"deviceId": WEB01}],
                "nacNotFound": [],
                "paths": [{"deviceId": WEB02, "dstIp": "203.0.113.71"}],
                "devicesWithoutIp": [],
                "indicatorTraffic": [
                    {"srcDeviceId": "device:prx-zh-01", "indicatorId": "ip:203.0.113.71"}
                ],
                "sources": [{"connectorId": "fortinac", "status": "ok"}],
            },
            [WEB01, WEB02, "ip:203.0.113.71"],
            id="SEC-INC-48243 network: its two web servers, nothing else",
        ),
        pytest.param(
            K.IDENTITY_RISK,
            {"users": [{"userId": "user:u10227", "riskLevel": "high"}], "notFound": []},
            ["user:u10227"],
            id="SEC-INC-48198 identity: the login its job named",
        ),
        (K.SANDBOX, {"reports": [], "notAnalysed": [SHA.upper()]}, [f"file:{SHA}"]),
        (K.EMAIL, {"messages": [{"mailId": "mail:<a1@mail.example>"}]}, ["mail:<a1@mail.example>"]),
        pytest.param(
            K.VULNERABILITIES,
            {"sources": [{"connectorId": "tenable"}]},
            [],
            id="a degraded vulnerabilities section holds only its sources",
        ),
    ],
)
def test_looked_up_names_the_subjects_a_saved_section_was_built_for(
    kind: ContextSectionKind, data: dict[str, JsonValue], expected: list[str]
) -> None:
    assert looked_up(kind, data) == expected


def test_looked_up_drops_malformed_and_foreign_values() -> None:
    data: dict[str, JsonValue] = {
        "devices": ["device:not-an-item", {"deviceId": "device:../etc"}, {"deviceId": 7}],
        "notFound": [{"deviceId": WEB01}, "firewall_rule:fw-zh-01-88", None],
    }
    assert looked_up(K.VULNERABILITIES, data) == []
    assert looked_up(K.ENDPOINT, {"devices": "device:ebk-zh-web01"}) == []
