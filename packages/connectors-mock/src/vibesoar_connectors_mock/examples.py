"""Valid example parameters for every mock action and query, as raw JSON (camelCase).

They are valid, in this order, against one suite into which SEC-INC-48213 has been
replayed, and every one of them changes the product state (for example the session that
``pam.terminate_session`` ends is the one ``pam.start_recorded_session`` opened). Tests
use them to exercise the whole catalog; playbooks and the UI can use them as defaults.
"""

from vibesoar_connectors_mock import demo
from vibesoar_contracts.base import JsonValue

RawParams = dict[str, JsonValue]

EXAMPLE_ACTION_PARAMS: dict[str, RawParams] = {
    "endpoint.isolate": {
        "deviceIds": [demo.LAPTOP_2],
        "isolationType": "Selective",
        "comment": f"{demo.INCIDENT_TICKET_ID}: precautionary isolation",
    },
    "endpoint.release_isolation": {
        "deviceIds": [demo.LAPTOP],
        "comment": f"{demo.INCIDENT_TICKET_ID}: device reimaged",
    },
    "endpoint.live_response": {
        "deviceId": demo.LAPTOP,
        "commands": [
            {"type": "GetFile", "argument": f"C:\\Users\\jmeier\\Downloads\\{demo.ZIP_NAME}"},
            {"type": "RunScript", "argument": "Collect-Autoruns.ps1"},
        ],
        "comment": f"{demo.INCIDENT_TICKET_ID}: collect evidence",
    },
    "endpoint.block_ioc": {
        "indicatorType": "IpAddress",
        "value": demo.C2_IP,
        "title": f"{demo.MALWARE_FAMILY} C2 ({demo.INCIDENT_TICKET_ID})",
        "expirationDays": 90,
    },
    "mail.purge": {
        "messageIds": [demo.MAIL_ID, demo.MAIL_ID_2],
        "purgeType": "softDelete",
    },
    "mail.block_sender": {
        "sender": demo.PHISH_DOMAIN,
        "note": f"{demo.INCIDENT_TICKET_ID}: phishing domain",
    },
    "firewall.push_object": {
        "name": "VS-C2-update-check",
        "type": "fqdn",
        "value": demo.C2_DOMAIN,
        "addressGroup": "VS-Blocklist",
        "comment": f"{demo.INCIDENT_TICKET_ID}",
    },
    "firewall.update_policy": {
        "policyId": 88,
        "status": "disable",
        "comment": "FW-CHG-48231: rule 88 off until FSSO is live",
    },
    "firewall.block_ip": {
        "ipAddresses": [demo.C2_IP],
        "comment": f"{demo.INCIDENT_TICKET_ID}: C2",
    },
    "nac.quarantine": {
        "deviceIds": [demo.LAPTOP],
        "reason": f"{demo.INCIDENT_TICKET_ID}: contain on the network as well",
    },
    "nac.release": {
        "deviceIds": [demo.LAPTOP],
        "reason": f"{demo.INCIDENT_TICKET_ID}: device reimaged",
    },
    "directory.reset_password": {
        "userId": "jmeier",
        "mustChangeAtNextLogon": True,
        "reason": f"{demo.INCIDENT_TICKET_ID}: credentials stolen",
    },
    "directory.disable_account": {
        "userId": "jmeier",
        "reason": f"{demo.INCIDENT_TICKET_ID}: until reimage",
    },
    "directory.add_group_member": {
        "userId": "jmeier",
        "groupId": "gg-zh-client-advisory",
        "requestTicketId": "ACC-REQ-31877",
    },
    "directory.remove_group_member": {
        "userId": "jmeier",
        "groupId": "gg-fs-zh01-finance-rw",
        "requestTicketId": "ACC-MVR-31880",
    },
    "entra.revoke_sessions": {
        "userIds": ["jmeier"],
        "reason": f"{demo.INCIDENT_TICKET_ID}: stolen credentials",
    },
    "entra.require_mfa_reregistration": {
        "userIds": ["jmeier"],
        "reason": f"{demo.INCIDENT_TICKET_ID}: stolen credentials",
    },
    "entra.confirm_compromised": {
        "userIds": ["jmeier"],
        "reason": f"{demo.INCIDENT_TICKET_ID}",
    },
    "entra.add_group_member": {
        "userId": "jmeier",
        "groupId": "5c8e2a7f-1d3b-4f6c-9a20-7e4b1c9d5f83",
        "reason": "Conditional access for risky users",
    },
    "entra.remove_group_member": {
        "userId": "rhuber",
        "groupId": "3a6f1c2e-9b4d-4e7a-8c15-2d9e7f0b6a41",
        "reason": "Access review result",
    },
    "pim.activate_role": {
        "userId": "avogel",
        "role": "security-operator",
        "ticketId": demo.INCIDENT_TICKET_ID,
        "justification": "Live response on LAPTOP-ZH-0412",
        "durationMinutes": 60,
    },
    "pim.deactivate_role": {"userId": "avogel", "role": "security-operator"},
    "pam.checkout_account": {
        "accountId": "27_3",
        "requestedBy": "avogel",
        "ticketId": demo.INCIDENT_TICKET_ID,
        "reason": "Local admin for forensic collection",
        "durationMinutes": 60,
    },
    "pam.checkin_account": {"accountId": "27_3", "requestedBy": "avogel"},
    "pam.start_recorded_session": {
        "accountId": "31_7",
        "targetDeviceId": demo.FILE_SERVER,
        "connectionComponent": "PSM-RDP",
        "requestedBy": "avogel",
        "ticketId": demo.INCIDENT_TICKET_ID,
        "reason": "Check FS-ZH01 for access from LAPTOP-ZH-0412",
    },
    "pam.terminate_session": {"sessionId": "psm-0001", "reason": "Analysis finished"},
    "vuln.start_scan": {"deviceIds": [demo.LAPTOP, demo.FILE_SERVER], "template": "basic"},
    "sandbox.submit_file": {
        "sha256": "0" * 63 + "1",
        "fileName": "quarterly-report.xlsx",
        "environment": "win11-x64",
    },
    "citrix.logoff_session": {
        "userIds": ["jmeier"],
        "reason": f"{demo.INCIDENT_TICKET_ID}: stolen credentials",
    },
}

EXAMPLE_QUERIES: dict[tuple[str, str], RawParams] = {
    ("defender-endpoint", "device"): {"deviceId": demo.LAPTOP},
    ("defender-endpoint", "device_timeline"): {"deviceId": demo.LAPTOP, "limit": 50},
    ("defender-endpoint", "alerts"): {"deviceId": demo.LAPTOP},
    ("defender-endpoint", "machine_actions"): {},
    ("defender-endpoint", "indicators"): {},
    ("defender-office", "message"): {"messageId": demo.MAIL_ID},
    ("defender-office", "messages_by_sender"): {"sender": demo.PHISH_SENDER},
    ("defender-office", "messages_by_recipient"): {"recipient": demo.upn("jmeier")},
    ("fortigate", "policy"): {"ruleId": demo.RULE_88},
    ("fortigate", "policies_matching"): {
        "srcIp": demo.LAPTOP_IP,
        "dstIp": demo.FILE_SERVER_IP,
        "port": 445,
    },
    ("fortigate", "traffic_log"): {"srcIp": demo.LAPTOP_IP},
    ("fortigate", "address_objects"): {},
    ("fortinac", "host"): {"deviceId": demo.LAPTOP},
    ("active-directory", "user"): {"userId": "jmeier"},
    ("active-directory", "user_groups"): {"userId": "jmeier"},
    ("active-directory", "group_members"): {"groupId": "gg-fs-zh01-finance-rw"},
    ("entra-id", "user"): {"userId": "jmeier"},
    ("entra-id", "risky_user"): {"userId": "jmeier"},
    ("entra-id", "sign_ins"): {"userId": "jmeier"},
    ("entra-pim", "eligible_roles"): {"userId": "avogel"},
    ("entra-pim", "active_assignments"): {},
    ("cyberark", "accounts"): {"targetDeviceId": demo.LAPTOP},
    ("cyberark", "sessions"): {"activeOnly": False},
    ("tenable", "asset_vulnerabilities"): {"deviceId": demo.LAPTOP},
    ("anyrun", "analysis"): {"sha256": demo.ZIP_SHA256},
    ("threat-intel", "indicator"): {"value": demo.C2_IP},
    ("citrix", "sessions"): {"userId": "jmeier"},
    ("servicenow-cmdb", "services"): {"number": "AA-1107"},
    ("servicenow-cmdb", "service_instances"): {"service": "AA-1042"},
    ("servicenow-cmdb", "hosts"): {"name": demo.LAPTOP_NAME},
}
"""``tenable``/``scan`` is left out: it needs a scan id from ``vuln.start_scan``."""
