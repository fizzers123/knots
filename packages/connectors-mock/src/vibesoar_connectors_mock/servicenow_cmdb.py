"""A ServiceNow-style CMDB: business services, their environments and the hosts (KNOTS D5).

Read only. The records look like the ServiceNow table API answers them (``number``,
``busines_criticality`` with its historic spelling, ``owned_by`` as a reference, the
environment as ``Production``/``Test``/``Development``), so the inventory sync of the
worker has a real normalisation job to do.

- **Service** (``AA-<4 digits>``): an application of Example Privatbank AG with its
  responsible person (``owned_by``), criticality, data classification and business unit.
- **Service instance** (``AT-<4 digits>``): one environment of a service. The PROD
  instance of ``AA-<n>`` is ``AT-<n+1>``, TEST ``AT-<n+2>``, DEV ``AT-<n+3>``.
- **Host**: a computer or server. Each one belongs to exactly one instance
  (``u_service_instance``).

Everything is fictional: people, services, ``.example`` domains, and only documentation
addresses (192.0.2.0/24 clients, 198.51.100.0/24 servers). Zurich (``ZH``) and Geneva
(``GE``) belong to Example Privatbank AG, Luxembourg (``LU``) to the EU subsidiary.
"""

import hashlib
from dataclasses import dataclass

from vibesoar_connector_sdk import InventoryItem, SecretsProvider
from vibesoar_connector_sdk.kinds.cmdb import (
    HostsQuery,
    InstancesQuery,
    PageQuery,
    ServicesQuery,
)
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.base import (
    Clock,
    MockConnector,
    Payload,
    inventory_item,
    utcnow,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability

CONNECTOR_ID = "servicenow-cmdb"
EU_COMPANY = "Example Privatbank (Europe) S.A."
EU_AD_DOMAIN = "corp.privatbank-europe.example"

CRITICALITY = {
    "tier0": "1 - most critical",
    "tier1": "2 - somewhat critical",
    "tier2": "3 - less critical",
    "tier3": "4 - not critical",
}
"""ServiceNow's ``busines_criticality`` choices, by KNOTS criticality."""
CLASSIFICATION = {
    "internal": "Internal",
    "confidential": "Confidential",
    "cid": "Strictly confidential (CID)",
}
ENVIRONMENT = {"PROD": "Production", "TEST": "Test", "DEV": "Development"}
SITES = {
    "ZH": ("Zurich", demo.ORGANISATION, demo.AD_DOMAIN),
    "GE": ("Geneva", demo.ORGANISATION, demo.AD_DOMAIN),
    "LU": ("Luxembourg", EU_COMPANY, EU_AD_DOMAIN),
}

CLIENT_OS = "Windows 11 Enterprise 23H2"
SERVER_OS = "Windows Server 2022 Standard"
LINUX_OS = "Red Hat Enterprise Linux 9.4"
LEGACY_OS = "Windows Server 2012 R2 Standard"
APPLIANCE_OS = "FortiOS 7.4"

OWNERS: dict[str, str] = {
    "nammann": "Nadia Ammann",
    "rhuber": "R. Huber",
    "sbrunner": "S. Brunner",
    "droth": "Daniel Roth",
    "msteiner": "M. Steiner",
    "lhofer": "L. Hofer",
    "cbaumann": "C. Baumann",
    "tschmid": "T. Schmid",
    "fwidmer": "F. Widmer",
    "lmoser": "L. Moser",
    "sgraf": "S. Graf",
    "ekunz": "E. Kunz",
    "bwyss": "B. Wyss",
    "parnold": "P. Arnold",
    "mgerber": "M. Gerber",
}
"""Service owners, login -> display name. The first six are people of the demo seed
(``vibesoar_db.seed``). Directory entries only: none of the new ones has a KNOTS login."""


@dataclass(frozen=True)
class Host:
    name: str
    ip: str
    site: str
    os: str = SERVER_OS
    server: bool = True


@dataclass(frozen=True)
class Instance:
    environment: str
    hosts: tuple[Host, ...]


@dataclass(frozen=True)
class Service:
    number: int
    name: str
    description: str
    criticality: str
    classification: str
    owner: str
    business_unit: str
    instances: tuple[Instance, ...]

    @property
    def id(self) -> str:
        return f"AA-{self.number:04d}"

    def instance_id(self, environment: str) -> str:
        offset = {"PROD": 1, "TEST": 2, "DEV": 3}[environment]
        return f"AT-{self.number + offset:04d}"


def _srv(name: str, last_octet: int, os: str = SERVER_OS) -> Host:
    return Host(name, f"198.51.100.{last_octet}", name.split("-")[1][:2], os)


def _laptop(site: str, number: int, last_octet: int) -> Host:
    return Host(f"LAPTOP-{site}-{number:04d}", f"192.0.2.{last_octet}", site, CLIENT_OS, False)


_SECOND_DEMO_LAPTOP = (388, 61)
"""``demo.LAPTOP_2``."""
_INCIDENT_LAPTOP = (412, 45)
"""``demo.LAPTOP``, the SEC-INC-48213 laptop of Jana Meier."""

_ZH_LAPTOPS = (
    (301, 30),
    (315, 31),
    (322, 32),
    (347, 33),
    (359, 34),
    (364, 35),
    (371, 36),
    _SECOND_DEMO_LAPTOP,
    (396, 37),
    (405, 38),
    _INCIDENT_LAPTOP,
    (419, 39),
    (427, 40),
    (433, 41),
    (448, 42),
    (456, 43),
    (463, 44),
    (471, 46),
)
_GE_LAPTOPS = ((107, 130), (112, 131), (124, 132), (131, 133), (145, 134), (158, 135))
_LU_LAPTOPS = ((21, 200), (34, 201), (42, 202), (57, 203))

SERVICES: tuple[Service, ...] = (
    Service(
        1042,
        "Client Workplace",
        "Managed Windows clients and virtual desktops of every site.",
        "tier2",
        "confidential",
        "nammann",
        "IT Workplace Services",
        (
            Instance(
                "PROD",
                (
                    *(_laptop("ZH", n, ip) for n, ip in _ZH_LAPTOPS),
                    *(_laptop("GE", n, ip) for n, ip in _GE_LAPTOPS),
                    *(_laptop("LU", n, ip) for n, ip in _LU_LAPTOPS),
                    _srv("CTX-ZH-VDA-07", 57),
                    _srv("CTX-ZH-VDA-08", 58),
                ),
            ),
            Instance("TEST", (_laptop("ZH", 9001, 240), _laptop("ZH", 9002, 241))),
            Instance("DEV", (_srv("WPDEV-ZH-01", 200),)),
        ),
    ),
    Service(
        1107,
        "Finance File Services",
        "File shares of Finance, including \\\\FS-ZH01\\Finance$.",
        "tier1",
        "confidential",
        "rhuber",
        "Finance",
        (
            Instance(
                "PROD",
                (
                    _srv("FS-ZH01", 20),
                    _srv("FS-ZH02", 21),
                    _srv("FS-GE01", 140),
                    _srv("FS-LU01", 170),
                ),
            ),
            Instance("TEST", (_srv("FS-ZH-T01", 201),)),
            Instance("DEV", (_srv("FS-ZH-D01", 202),)),
        ),
    ),
    Service(
        1160,
        "E-Banking Portal",
        "Online and mobile banking for private clients.",
        "tier0",
        "cid",
        "cbaumann",
        "Digital Banking",
        (
            Instance(
                "PROD",
                (
                    _srv("EBK-ZH-WEB01", 40, LINUX_OS),
                    _srv("EBK-ZH-WEB02", 41, LINUX_OS),
                    _srv("EBK-ZH-APP01", 42, LINUX_OS),
                    _srv("EBK-ZH-APP02", 43, LINUX_OS),
                    _srv("EBK-GE-WEB01", 132, LINUX_OS),
                ),
            ),
            Instance(
                "TEST",
                (_srv("EBK-ZH-T-WEB01", 206, LINUX_OS), _srv("EBK-ZH-T-APP01", 207, LINUX_OS)),
            ),
            Instance("DEV", (_srv("EBK-ZH-D-APP01", 208, LINUX_OS),)),
        ),
    ),
    Service(
        1210,
        "Privileged Access Management",
        "Password vault and recorded privileged sessions.",
        "tier1",
        "confidential",
        "mgerber",
        "IT Security",
        (
            Instance(
                "PROD",
                (_srv("PAM-ZH-VAULT01", 103), _srv("PAM-ZH-PSM01", 104), _srv("PAM-GE-PSM01", 141)),
            ),
            Instance("TEST", (_srv("PAM-ZH-T01", 229),)),
            Instance("DEV", (_srv("PAM-ZH-D01", 230),)),
        ),
    ),
    Service(
        1250,
        "Identity and Directory Services",
        "Active Directory, the Entra ID sync and the domain controllers.",
        "tier0",
        "confidential",
        "lhofer",
        "IT Security",
        (
            Instance(
                "PROD",
                (
                    _srv("DC-ZH-01", 100),
                    _srv("DC-ZH-02", 101),
                    _srv("AADC-ZH-01", 102),
                    _srv("DC-GE-01", 139),
                    _srv("DC-LU-01", 175),
                ),
            ),
            Instance("TEST", (_srv("DC-ZH-T01", 227),)),
            Instance("DEV", (_srv("DC-ZH-D01", 228),)),
        ),
    ),
    Service(
        1301,
        "Payments Hub",
        "Payment entry, release and the SIC and SEPA interfaces.",
        "tier0",
        "cid",
        "sbrunner",
        "Payments Operations",
        (
            Instance(
                "PROD",
                (
                    _srv("PAY-ZH-APP01", 31),
                    _srv("PAY-ZH-APP02", 32),
                    _srv("PAY-ZH-DB01", 33, LINUX_OS),
                    _srv("PAY-GE-APP01", 136),
                ),
            ),
            Instance(
                "TEST",
                (_srv("PAY-ZH-T-APP01", 203), _srv("PAY-ZH-T-LEG01", 204, LEGACY_OS)),
            ),
            Instance("DEV", (_srv("PAY-ZH-D-APP01", 205),)),
        ),
    ),
    Service(
        1330,
        "Treasury Management",
        "Liquidity, cash positions and money market deals.",
        "tier1",
        "confidential",
        "fwidmer",
        "Treasury",
        (
            Instance("PROD", (_srv("TRS-ZH-APP01", 60), _srv("TRS-ZH-DB01", 66, LINUX_OS))),
            Instance("TEST", (_srv("TRS-ZH-T-APP01", 211),)),
            Instance("DEV", (_srv("TRS-ZH-D-APP01", 212),)),
        ),
    ),
    Service(
        1360,
        "Trading Gateway",
        "Order routing to the exchanges and brokers.",
        "tier0",
        "confidential",
        "lmoser",
        "Trading and Markets",
        (
            Instance(
                "PROD",
                (
                    _srv("TRD-ZH-GW01", 62, LINUX_OS),
                    _srv("TRD-ZH-GW02", 63, LINUX_OS),
                    _srv("TRD-GE-GW01", 137, LINUX_OS),
                ),
            ),
            Instance("TEST", (_srv("TRD-ZH-T-GW01", 213, LINUX_OS),)),
            Instance("DEV", (_srv("TRD-ZH-D-GW01", 214, LINUX_OS),)),
        ),
    ),
    Service(
        1380,
        "Market Data Services",
        "Prices and reference data feeds.",
        "tier2",
        "internal",
        "sgraf",
        "Trading and Markets",
        (
            Instance(
                "PROD", (_srv("MKD-ZH-FEED01", 64, LINUX_OS), _srv("MKD-ZH-FEED02", 65, LINUX_OS))
            ),
            Instance("TEST", (_srv("MKD-ZH-T-FEED01", 215, LINUX_OS),)),
        ),
    ),
    Service(
        1400,
        "Core Banking Platform",
        "Accounts, positions and bookings (the fictional Corvus Core suite).",
        "tier0",
        "cid",
        "tschmid",
        "Banking Operations",
        (
            Instance(
                "PROD",
                (
                    _srv("CBS-ZH-APP01", 50, LINUX_OS),
                    _srv("CBS-ZH-APP02", 51, LINUX_OS),
                    _srv("CBS-ZH-DB01", 52, LINUX_OS),
                    _srv("CBS-GE-DB01", 138, LINUX_OS),
                ),
            ),
            Instance("TEST", (_srv("CBS-ZH-T-APP01", 209, LINUX_OS),)),
            Instance("DEV", (_srv("CBS-ZH-D-APP01", 210, LINUX_OS),)),
        ),
    ),
    Service(
        1440,
        "Regulatory Reporting",
        "FINMA, SNB and DORA reporting of the group and the EU subsidiary.",
        "tier1",
        "confidential",
        "droth",
        "Finance",
        (
            Instance(
                "PROD",
                (_srv("REG-ZH-APP01", 23), _srv("REG-ZH-DB01", 24), _srv("REG-LU-APP01", 171)),
            ),
            Instance("TEST", (_srv("REG-ZH-T-APP01", 216),)),
            Instance("DEV", (_srv("REG-ZH-D-APP01", 217),)),
        ),
    ),
    Service(
        1470,
        "HR Information System",
        "Personnel records, payroll interface and recruiting.",
        "tier2",
        "confidential",
        "ekunz",
        "Human Resources",
        (
            Instance("PROD", (_srv("HRS-ZH-APP01", 70), _srv("HRS-ZH-DB01", 71, LINUX_OS))),
            Instance("TEST", (_srv("HRS-ZH-T-APP01", 218),)),
        ),
    ),
    Service(
        1490,
        "Document Management",
        "Client dossiers, contracts and the archive.",
        "tier1",
        "cid",
        "bwyss",
        "Banking Operations",
        (
            Instance(
                "PROD",
                (
                    _srv("DMS-ZH-APP01", 72),
                    _srv("DMS-ZH-APP02", 73),
                    _srv("DMS-ZH-DB01", 74, LINUX_OS),
                    _srv("DMS-GE-APP01", 143),
                ),
            ),
            Instance("TEST", (_srv("DMS-ZH-T-APP01", 219),)),
            Instance("DEV", (_srv("DMS-ZH-D-APP01", 220),)),
        ),
    ),
    Service(
        1510,
        "Secure Internet Access",
        "Web proxies of every site; all internet traffic of the clients passes them.",
        "tier1",
        "internal",
        "msteiner",
        "Network Security",
        (
            Instance(
                "PROD",
                (
                    _srv(demo.PROXY_NAME, 10, LINUX_OS),
                    _srv("PRX-ZH-02", 11, LINUX_OS),
                    _srv("PRX-GE-01", 144, LINUX_OS),
                    _srv("PRX-LU-01", 174, LINUX_OS),
                ),
            ),
            Instance("TEST", (_srv("PRX-ZH-T01", 225, LINUX_OS),)),
            Instance("DEV", (_srv("PRX-ZH-D01", 226, LINUX_OS),)),
        ),
    ),
    Service(
        1520,
        "Remote Access VPN",
        "VPN gateways for staff working remotely.",
        "tier1",
        "internal",
        "msteiner",
        "Network Security",
        (
            Instance(
                "PROD",
                (
                    _srv("VPN-ZH-01", 90, APPLIANCE_OS),
                    _srv("VPN-ZH-02", 91, APPLIANCE_OS),
                    _srv("VPN-GE-01", 145, APPLIANCE_OS),
                    _srv("VPN-LU-01", 173, APPLIANCE_OS),
                ),
            ),
            Instance("TEST", (_srv("VPN-ZH-T01", 223, APPLIANCE_OS),)),
            Instance("DEV", (_srv("VPN-ZH-D01", 224, APPLIANCE_OS),)),
        ),
    ),
    Service(
        1550,
        "Mail and Collaboration",
        "Mail gateways, Exchange and the team sites.",
        "tier1",
        "confidential",
        "parnold",
        "IT Workplace Services",
        (
            Instance(
                "PROD",
                (
                    _srv("MX-ZH-01", 80, LINUX_OS),
                    _srv("MX-ZH-02", 81, LINUX_OS),
                    _srv("EXC-ZH-01", 82),
                    _srv("EXC-GE-01", 146),
                    _srv("EXC-LU-01", 172),
                ),
            ),
            Instance("TEST", (_srv("EXC-ZH-T01", 221),)),
            Instance("DEV", (_srv("EXC-ZH-D01", 222),)),
        ),
    ),
    Service(
        1580,
        "Print Services",
        "Print servers and the managed print fleet.",
        "tier3",
        "internal",
        "nammann",
        "IT Workplace Services",
        (
            Instance(
                "PROD", (_srv("PRT-ZH-01", 110), _srv("PRT-GE-01", 147), _srv("PRT-LU-01", 176))
            ),
            Instance("TEST", (_srv("PRT-ZH-T01", 231),)),
        ),
    ),
)

CLIENT_WORKPLACE_PROD = "AT-1043"
FINANCE_FILES_PROD = "AT-1108"


def sys_id(key: str) -> str:
    """A stable 32 hex character ``sys_id`` per record."""
    return hashlib.sha256(f"{CONNECTOR_ID}:{key}".encode()).hexdigest()[:32]


def _user_ref(login: str) -> Payload:
    return {
        "user_name": login,
        "name": OWNERS[login],
        "email": demo.upn(login),
        "sys_id": sys_id(f"sys_user:{login}"),
    }


def _service_record(service: Service) -> Payload:
    return {
        "sys_id": sys_id(service.id),
        "sys_class_name": "cmdb_ci_service_business",
        "number": service.id,
        "name": service.name,
        "short_description": service.description,
        "busines_criticality": CRITICALITY[service.criticality],
        "u_data_classification": CLASSIFICATION[service.classification],
        "owned_by": _user_ref(service.owner),
        "u_business_unit": service.business_unit,
        "operational_status": "1",
    }


def _instance_record(service: Service, instance: Instance) -> Payload:
    environment = ENVIRONMENT[instance.environment]
    return {
        "sys_id": sys_id(service.instance_id(instance.environment)),
        "sys_class_name": "cmdb_ci_service_auto",
        "number": service.instance_id(instance.environment),
        "name": f"{service.name} {instance.environment}",
        "service": service.id,
        "environment": environment,
        "operational_status": "1",
    }


def _host_record(service: Service, instance: Instance, host: Host) -> Payload:
    location, company, domain = SITES[host.site]
    return {
        "sys_id": sys_id(host.name),
        "sys_class_name": "cmdb_ci_server" if host.server else "cmdb_ci_computer",
        "name": host.name,
        "fqdn": f"{host.name.lower()}.{domain}",
        "ip_address": host.ip,
        "os": host.os,
        "location": location,
        "company": company,
        "u_service_instance": service.instance_id(instance.environment),
        "environment": ENVIRONMENT[instance.environment],
        "install_status": "1",
    }


def _records() -> tuple[list[Payload], list[Payload], list[Payload]]:
    services: list[Payload] = []
    instances: list[Payload] = []
    hosts: list[Payload] = []
    for service in SERVICES:
        services.append(_service_record(service))
        for instance in service.instances:
            instances.append(_instance_record(service, instance))
            hosts.extend(_host_record(service, instance, host) for host in instance.hosts)
    return services, instances, hosts


def _page(records: list[Payload], params: PageQuery) -> list[Payload]:
    return records[params.offset : params.offset + params.limit]


def _text(record: Payload, key: str) -> str:
    value: JsonValue = record.get(key)
    return value if isinstance(value, str) else ""


class ServiceNowCmdbMock(MockConnector):
    connector_id = CONNECTOR_ID
    product = "ServiceNow CMDB"
    capabilities = (Capability.TICKETING,)

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        super().__init__(secrets=secrets, now=now)
        self.services, self.instances, self.hosts = _records()
        self._add_query("services", ServicesQuery, self._q_services)
        self._add_query("service_instances", InstancesQuery, self._q_instances)
        self._add_query("hosts", HostsQuery, self._q_hosts)

    def move_host(self, name: str, instance_id: str) -> None:
        """Assign a host to another instance, as a CMDB editor would."""
        host = next(h for h in self.hosts if h["name"] == name)
        if not any(i["number"] == instance_id for i in self.instances):
            msg = f"unknown service instance {instance_id}"
            raise KeyError(msg)
        host["u_service_instance"] = instance_id

    def set_owner(self, service_id: str, login: str, display_name: str) -> None:
        """Hand a service to another responsible person."""
        service = next(s for s in self.services if s["number"] == service_id)
        service["owned_by"] = {
            "user_name": login,
            "name": display_name,
            "email": demo.upn(login),
            "sys_id": sys_id(f"sys_user:{login}"),
        }

    def _inventory(self) -> list[InventoryItem]:
        items = [
            inventory_item(f"service:{_text(s, 'number').lower()}", _text(s, "name"), s)
            for s in self.services
        ]
        items += [
            inventory_item(f"service_instance:{_text(i, 'number').lower()}", _text(i, "name"), i)
            for i in self.instances
        ]
        items += [
            inventory_item(f"device:{_text(h, 'name').lower()}", _text(h, "name"), h)
            for h in self.hosts
        ]
        return items

    def _state(self) -> Payload:
        return {
            "hosts": {_text(h, "name"): _text(h, "u_service_instance") for h in self.hosts},
            "owners": {_text(s, "number"): s["owned_by"] for s in self.services if "owned_by" in s},
        }

    def _q_services(self, params: ServicesQuery) -> list[Payload]:
        found = [s for s in self.services if params.number in (None, s["number"])]
        if params.number is not None and not found:
            raise self._not_found(f"service {params.number}")
        return _page(found, params)

    def _q_instances(self, params: InstancesQuery) -> list[Payload]:
        return _page([i for i in self.instances if params.service in (None, i["service"])], params)

    def _q_hosts(self, params: HostsQuery) -> list[Payload]:
        name = params.name.upper() if params.name is not None else None
        found = [
            h
            for h in self.hosts
            if name in (None, h["name"])
            and params.service_instance in (None, h["u_service_instance"])
        ]
        if name is not None and not found:
            raise self._not_found(f"host {params.name}")
        return _page(found, params)
