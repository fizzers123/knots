"""Fictional demo data shared by the mocks (Example Privatbank AG, Zurich).

Everything here is invented: ``.example`` domains, documentation IP ranges
(192.0.2.0/24 office clients, 198.51.100.0/24 servers, 203.0.113.0/24 internet),
documentation MAC addresses (00-00-5E-00-53-xx) and made-up people.
"""

from datetime import UTC, datetime

ORGANISATION = "Example Privatbank AG"
MAIL_DOMAIN = "privatbank.example"
AD_DOMAIN = "corp.privatbank.example"
NETBIOS = "PRIVATBANK"
TENANT_ID = "8c1f4e2a-6b3d-4f7e-9a10-5d2c7b8e4f61"

INCIDENT_TICKET_ID = "SEC-INC-48213"
FIREWALL_REQUEST_ID = "FW-REQ-31402"

USERS: dict[str, tuple[str, str, str]] = {
    "jmeier": ("Jana Meier", "Finance ZH", "Accountant"),
    "rkeller": ("R. Keller", "Security Operations", "SOC Analyst L2"),
    "avogel": ("A. Vogel", "Security Operations", "SOC Analyst L1"),
    "msteiner": ("M. Steiner", "Network Security", "Head of Network Security"),
    "rhuber": ("R. Huber", "Finance ZH", "Head of Finance Operations"),
}
"""login -> (display name, department, title), as in the VS-041 seed (``vibesoar_db.seed.demo``),
which wins. jmeier is the victim (Finance ZH). rkeller is SOC L2, avogel SOC L1, msteiner
Network Security (approver), rhuber Finance ZH (business owner of FS-ZH01 and of rule #88)."""

LAPTOP = "device:laptop-zh-0412"
LAPTOP_NAME = "LAPTOP-ZH-0412"
LAPTOP_FQDN = f"laptop-zh-0412.{AD_DOMAIN}"
LAPTOP_IP = "192.0.2.45"
LAPTOP_MAC = "00:00:5E:00:53:12"
LAPTOP_MDE_ID = "4f1c9e7a2b6d8035c1e4a9f70b2d6c8e1a3f5b79"

LAPTOP_2 = "device:laptop-zh-0388"
LAPTOP_2_NAME = "LAPTOP-ZH-0388"
LAPTOP_2_IP = "192.0.2.61"
LAPTOP_2_MAC = "00:00:5E:00:53:2A"
LAPTOP_2_MDE_ID = "9b2e6d1f4a7c3058e2b9d6a1c4f7083b5e2a9d61"

FILE_SERVER = "device:fs-zh01"
FILE_SERVER_NAME = "FS-ZH01"
FILE_SERVER_FQDN = f"fs-zh01.{AD_DOMAIN}"
FILE_SERVER_IP = "198.51.100.20"
FILE_SERVER_MDE_ID = "1d7a3c9e5b2f6084a1d7c3e9b5f2a6081c4e7d93"

VDA = "device:ctx-zh-vda-07"
VDA_NAME = "CTX-ZH-VDA-07"
VDA_IP = "198.51.100.57"

PROXY_IP = "198.51.100.10"
PROXY_NAME = "PRX-ZH-01"

C2_IP = "203.0.113.47"
C2_DOMAIN = "update-check.example"
PHISH_DOMAIN = "invoices-portal.example"
PHISH_SENDER = f"billing@{PHISH_DOMAIN}"
ATTACKER_SIGNIN_IP = "203.0.113.88"

MAIL_ID = "mail:7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13"
MAIL_NETWORK_ID = "7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13"
MAIL_INTERNET_ID = f"<20261027.0731.48213@{PHISH_DOMAIN}>"
MAIL_ID_2 = "mail:c2e95b17-8d3a-4f60-b1e4-7a9d2c5f8e30"
MAIL_NETWORK_ID_2 = "c2e95b17-8d3a-4f60-b1e4-7a9d2c5f8e30"
MAIL_SUBJECT = "Offene Rechnung 2026-10 / Outstanding invoice"
ZIP_NAME = "Rechnung_2026-10.zip"
ZIP_SHA256 = "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261"
EXE_NAME = "Rechnung_2026-10.pdf.exe"
EXE_SHA256 = "e4a92c7f1b5d3086a2e4c9f71b5d3a08e6c2a4f9d1b7e305c8a2e6f4d0b9c713"
FILE_ZIP = f"file:{ZIP_SHA256}"
FILE_EXE = f"file:{EXE_SHA256}"
PROCESS_7ZIP = "process:laptop-zh-0412-7zfm-5124"
PROCESS_STEALER = "process:laptop-zh-0412-stealer-6420"
MALWARE_FAMILY = "VaultLeech"

CVE_7ZIP = "vulnerability:cve-2025-0411"
"""7-Zip Mark-of-the-Web bypass, fixed in 24.09."""
APP_7ZIP = "application:7-zip"

FIREWALL_NAME = "fw-zh-01"
RULE_88 = "firewall_rule:fw-zh-01-88"
RULE_12 = "firewall_rule:fw-zh-01-12"
RULE_40 = "firewall_rule:fw-zh-01-40"
ZONE_OFFICE = "zone:office-clients"
ZONE_FINANCE = "zone:srv-finance"
ZONE_DMZ = "zone:dmz-proxy"
ZONE_INTERNET = "zone:internet"
ZONE_QUARANTINE = "zone:quarantine"
SHARE_FINANCE = "share:fs-zh01-finance"
RULE_88_CREATED = datetime(2022, 3, 14, 9, 12, tzinfo=UTC)
RULE_88_REASON = (
    "Finance staff need SMB access to FS-ZH01. Temporarily opened to all office clients "
    "until FSSO is live."
)

LOCALHOST_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def user_id(login: str) -> str:
    return f"user:{login}"


def upn(login: str) -> str:
    return f"{login}@{MAIL_DOMAIN}"
