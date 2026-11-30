"""The inventory as the first CMDB sync leaves it (KN-012): services, instances, hosts.

A copy of ``vibesoar_connectors_mock.servicenow_cmdb`` (same ids, names, owners, hosts and
addresses), so seeded work items can name services and hosts before the worker's first
sync, and the inventory panels answer ``ok`` right after ``vs-db seed demo``. The sync
then takes over: it updates these rows in place, refreshes ``synced_at`` every 15
minutes and adds the remaining hosts and the graph edges. Rows are only inserted when
missing, so a re-seed never undoes a sync.

``synced_at`` is the time of the seed (``now()`` of its transaction): a fixed time would
make the inventory look stale. Re-runs keep the first value (``ON CONFLICT DO NOTHING``).

Hosts: only those the seeded work items name, as ``device`` entities with the attributes
the sync writes (``serviceInstanceId`` and the ``cmdb`` block).
"""

from dataclasses import dataclass

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Classification, EntityKind
from vibesoar_contracts.inventory import (
    HOST_SERVICE_INSTANCE_ATTRIBUTE,
    Environment,
    ServiceCriticality,
)
from vibesoar_db.seed.demo.model import SeedEntity
from vibesoar_db.seed.demo.org import AD_DOMAIN, ORGANISATION

CMDB = "servicenow-cmdb"
EU_COMPANY = "Example Privatbank (Europe) S.A."
EU_AD_DOMAIN = "corp.privatbank-europe.example"

T0, T1, T2, T3 = (
    ServiceCriticality.TIER0,
    ServiceCriticality.TIER1,
    ServiceCriticality.TIER2,
    ServiceCriticality.TIER3,
)
PROD, TEST, DEV = Environment.PROD, Environment.TEST, Environment.DEV
OFFSET = {PROD: 1, TEST: 2, DEV: 3}
"""The PROD instance of ``AA-<n>`` is ``AT-<n+1>``, TEST ``AT-<n+2>``, DEV ``AT-<n+3>``."""

CLIENT_OS = "Windows 11 Enterprise 23H2"
SERVER_OS = "Windows Server 2022 Standard"
LINUX_OS = "Red Hat Enterprise Linux 9.4"
LEGACY_OS = "Windows Server 2012 R2 Standard"
APPLIANCE_OS = "FortiOS 7.4"


@dataclass(frozen=True)
class SeedService:
    number: int
    name: str
    description: str
    criticality: ServiceCriticality
    classification: Classification
    owner: str
    business_unit: str
    environments: tuple[Environment, ...] = (PROD, TEST, DEV)

    @property
    def id(self) -> str:
        return f"AA-{self.number:04d}"

    def instance_id(self, environment: Environment) -> str:
        return f"AT-{self.number + OFFSET[environment]:04d}"


_I, _C, _X = Classification.INTERNAL, Classification.CONFIDENTIAL, Classification.CID

SERVICES: tuple[SeedService, ...] = (
    SeedService(
        1042,
        "Client Workplace",
        "Managed Windows clients and virtual desktops of every site.",
        T2,
        _C,
        "nammann",
        "IT Workplace Services",
    ),
    SeedService(
        1107,
        "Finance File Services",
        "File shares of Finance, including \\\\FS-ZH01\\Finance$.",
        T1,
        _C,
        "rhuber",
        "Finance",
    ),
    SeedService(
        1160,
        "E-Banking Portal",
        "Online and mobile banking for private clients.",
        T0,
        _X,
        "cbaumann",
        "Digital Banking",
    ),
    SeedService(
        1210,
        "Privileged Access Management",
        "Password vault and recorded privileged sessions.",
        T1,
        _C,
        "mgerber",
        "IT Security",
    ),
    SeedService(
        1250,
        "Identity and Directory Services",
        "Active Directory, the Entra ID sync and the domain controllers.",
        T0,
        _C,
        "lhofer",
        "IT Security",
    ),
    SeedService(
        1301,
        "Payments Hub",
        "Payment entry, release and the SIC and SEPA interfaces.",
        T0,
        _X,
        "sbrunner",
        "Payments Operations",
    ),
    SeedService(
        1330,
        "Treasury Management",
        "Liquidity, cash positions and money market deals.",
        T1,
        _C,
        "fwidmer",
        "Treasury",
    ),
    SeedService(
        1360,
        "Trading Gateway",
        "Order routing to the exchanges and brokers.",
        T0,
        _C,
        "lmoser",
        "Trading and Markets",
    ),
    SeedService(
        1380,
        "Market Data Services",
        "Prices and reference data feeds.",
        T2,
        _I,
        "sgraf",
        "Trading and Markets",
        (PROD, TEST),
    ),
    SeedService(
        1400,
        "Core Banking Platform",
        "Accounts, positions and bookings (the fictional Corvus Core suite).",
        T0,
        _X,
        "tschmid",
        "Banking Operations",
    ),
    SeedService(
        1440,
        "Regulatory Reporting",
        "FINMA, SNB and DORA reporting of the group and the EU subsidiary.",
        T1,
        _C,
        "droth",
        "Finance",
    ),
    SeedService(
        1470,
        "HR Information System",
        "Personnel records, payroll interface and recruiting.",
        T2,
        _C,
        "ekunz",
        "Human Resources",
        (PROD, TEST),
    ),
    SeedService(
        1490,
        "Document Management",
        "Client dossiers, contracts and the archive.",
        T1,
        _X,
        "bwyss",
        "Banking Operations",
    ),
    SeedService(
        1510,
        "Secure Internet Access",
        "Web proxies of every site; all internet traffic of the clients passes them.",
        T1,
        _I,
        "msteiner",
        "Network Security",
    ),
    SeedService(
        1520,
        "Remote Access VPN",
        "VPN gateways for staff working remotely.",
        T1,
        _I,
        "msteiner",
        "Network Security",
    ),
    SeedService(
        1550,
        "Mail and Collaboration",
        "Mail gateways, Exchange and the team sites.",
        T1,
        _C,
        "parnold",
        "IT Workplace Services",
    ),
    SeedService(
        1580,
        "Print Services",
        "Print servers and the managed print fleet.",
        T3,
        _I,
        "nammann",
        "IT Workplace Services",
        (PROD, TEST),
    ),
)
BY_ID: dict[str, SeedService] = {s.id: s for s in SERVICES}

CLIENT_WORKPLACE = "AA-1042"
FINANCE_FILES = "AA-1107"
E_BANKING = "AA-1160"
PAM = "AA-1210"
DIRECTORY = "AA-1250"
PAYMENTS_HUB = "AA-1301"
TREASURY = "AA-1330"
MARKET_DATA = "AA-1380"
CORE_BANKING = "AA-1400"
REGULATORY_REPORTING = "AA-1440"
DOCUMENTS = "AA-1490"
REMOTE_ACCESS = "AA-1520"
MAIL = "AA-1550"
PRINT = "AA-1580"


@dataclass(frozen=True)
class SeedHost:
    name: str
    service_id: str
    environment: Environment
    ip: str
    os: str = SERVER_OS
    site: str = "ZH"

    @property
    def entity_id(self) -> str:
        return f"device:{self.name.lower()}"

    @property
    def instance_id(self) -> str:
        return BY_ID[self.service_id].instance_id(self.environment)


SITES = {
    "ZH": ("Zurich", ORGANISATION, AD_DOMAIN),
    "GE": ("Geneva", ORGANISATION, AD_DOMAIN),
    "LU": ("Luxembourg", EU_COMPANY, EU_AD_DOMAIN),
}

HOSTS: tuple[SeedHost, ...] = (
    SeedHost("EBK-ZH-WEB01", E_BANKING, PROD, "198.51.100.40", LINUX_OS),
    SeedHost("EBK-ZH-WEB02", E_BANKING, PROD, "198.51.100.41", LINUX_OS),
    SeedHost("EBK-GE-WEB01", E_BANKING, PROD, "198.51.100.132", LINUX_OS, "GE"),
    SeedHost("EBK-ZH-D-APP01", E_BANKING, DEV, "198.51.100.208", LINUX_OS),
    SeedHost("PAY-ZH-APP01", PAYMENTS_HUB, PROD, "198.51.100.31"),
    SeedHost("PAY-ZH-T-APP01", PAYMENTS_HUB, TEST, "198.51.100.203"),
    SeedHost("PAY-ZH-T-LEG01", PAYMENTS_HUB, TEST, "198.51.100.204", LEGACY_OS),
    SeedHost("DC-ZH-01", DIRECTORY, PROD, "198.51.100.100"),
    SeedHost("PAM-ZH-PSM01", PAM, PROD, "198.51.100.104"),
    SeedHost("VPN-ZH-01", REMOTE_ACCESS, PROD, "198.51.100.90", APPLIANCE_OS),
    SeedHost("VPN-ZH-02", REMOTE_ACCESS, PROD, "198.51.100.91", APPLIANCE_OS),
    SeedHost("VPN-GE-01", REMOTE_ACCESS, PROD, "198.51.100.145", APPLIANCE_OS, "GE"),
    SeedHost("VPN-LU-01", REMOTE_ACCESS, PROD, "198.51.100.173", APPLIANCE_OS, "LU"),
    SeedHost("VPN-ZH-T01", REMOTE_ACCESS, TEST, "198.51.100.223", APPLIANCE_OS),
    SeedHost("VPN-ZH-D01", REMOTE_ACCESS, DEV, "198.51.100.224", APPLIANCE_OS),
    SeedHost("PRT-ZH-01", PRINT, PROD, "198.51.100.110"),
    SeedHost("PRT-LU-01", PRINT, PROD, "198.51.100.176", site="LU"),
    SeedHost("TRS-ZH-APP01", TREASURY, PROD, "198.51.100.60"),
    SeedHost("MKD-ZH-FEED01", MARKET_DATA, PROD, "198.51.100.64", LINUX_OS),
    SeedHost("CTX-ZH-VDA-07", CLIENT_WORKPLACE, PROD, "198.51.100.57"),
    SeedHost("LAPTOP-ZH-0359", CLIENT_WORKPLACE, PROD, "192.0.2.34", CLIENT_OS),
    SeedHost("LAPTOP-GE-0124", CLIENT_WORKPLACE, PROD, "192.0.2.132", CLIENT_OS, "GE"),
)
"""The hosts the seeded work items name (subset of the CMDB's 121)."""

VPN_HOSTS = tuple(h.entity_id for h in HOSTS if h.service_id == REMOTE_ACCESS)


def _host_entity(host: SeedHost) -> SeedEntity:
    location, company, domain = SITES[host.site]
    fqdn = f"{host.name.lower()}.{domain}"
    cmdb: dict[str, JsonValue] = {
        "serviceId": host.service_id,
        "environment": host.environment.value,
        "fqdn": fqdn,
        "ipAddress": host.ip,
        "os": host.os,
        "location": location,
        "company": company,
    }
    return SeedEntity(
        id=host.entity_id,
        kind=EntityKind.DEVICE,
        display_name=host.name,
        attributes={
            "classification": "internal",
            "os": host.os,
            "fqdn": fqdn,
            "ipAddress": host.ip,
            HOST_SERVICE_INSTANCE_ATTRIBUTE: host.instance_id,
            "cmdb": cmdb,
        },
        sources=(CMDB,),
        aliases=(fqdn,),
    )


HOST_ENTITIES: tuple[SeedEntity, ...] = tuple(_host_entity(h) for h in HOSTS)
