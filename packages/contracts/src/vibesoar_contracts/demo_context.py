# ruff: noqa: E501 - demo data: long hashes, paths and command lines stay on one line
"""The full context of the demo incident SEC-INC-48213: all seven sections in the shape
the enrichment pipeline stores (VS-021). Used by the operation examples, so ``vite dev``
with MSW shows every tab. Fictional data only: documentation IP ranges, ``.example``
domains.
"""

from vibesoar_contracts.base import JsonValue

SEC_INC_48213_CONTEXT: list[dict[str, JsonValue]] = [
    {
        "kind": "endpoint",
        "status": "ok",
        "source": "defender-endpoint",
        "fetchedAt": "2026-10-27T07:44:00Z",
        "data": {
            "sources": [
                {
                    "connectorId": "defender-endpoint",
                    "status": "ok",
                    "fetchedAt": "2026-10-27T07:44:00Z",
                    "message": None,
                }
            ],
            "notFound": [],
            "devices": [
                {
                    "deviceId": "device:laptop-zh-0412",
                    "isolated": True,
                    "riskScore": "High",
                    "machine": {
                        "id": "4f1c9e7a2b6d8035c1e4a9f70b2d6c8e1a3f5b79",
                        "computerDnsName": "laptop-zh-0412.corp.privatbank.example",
                        "osPlatform": "Windows11",
                        "osVersion": "10.0.22631",
                        "lastIpAddress": "192.0.2.45",
                        "rbacGroupName": "ZH-Clients",
                        "loggedOnUsers": [{"accountName": "jmeier", "domainName": "PRIVATBANK"}],
                    },
                    "alerts": [
                        {
                            "id": "da638650000000000001",
                            "title": "Information stealing malware communicating with a known C2 server",
                            "severity": "High",
                            "status": "New",
                            "category": "CredentialAccess",
                            "alertCreationTime": "2026-10-27T07:38:00Z",
                            "mitreTechniques": ["T1566.001", "T1553.005", "T1555.003", "T1071.001"],
                            "relatedUser": {"userName": "jmeier", "domainName": "PRIVATBANK"},
                        }
                    ],
                    "machineActions": [
                        {
                            "id": "ma-auto-0001",
                            "type": "Isolate",
                            "status": "Succeeded",
                            "requestor": "Automated investigation",
                            "creationDateTimeUtc": "2026-10-27T07:39:00Z",
                        }
                    ],
                    "timeline": [
                        {
                            "timestamp": "2026-10-27T07:31:40Z",
                            "actionType": "FileCreated",
                            "fileName": "Rechnung_2026-10.pdf.exe",
                        },
                        {
                            "timestamp": "2026-10-27T07:37:10Z",
                            "actionType": "ConnectionSuccess",
                            "remoteIp": "203.0.113.47",
                        },
                    ],
                }
            ],
        },
    },
    {
        "kind": "network",
        "status": "ok",
        "source": "fortigate",
        "fetchedAt": "2026-10-27T07:44:00Z",
        "data": {
            "sources": [
                {
                    "connectorId": "fortinac",
                    "status": "ok",
                    "fetchedAt": "2026-10-27T07:44:00Z",
                    "message": None,
                },
                {
                    "connectorId": "fortigate",
                    "status": "ok",
                    "fetchedAt": "2026-10-27T07:44:00Z",
                    "message": None,
                },
            ],
            "nac": [
                {
                    "deviceId": "device:laptop-zh-0412",
                    "zoneId": "zone:office-clients",
                    "vlan": 20,
                    "quarantined": False,
                    "ipAddress": "192.0.2.45",
                    "host": {"hostName": "LAPTOP-ZH-0412", "posture": "Compliant"},
                }
            ],
            "paths": [
                {
                    "deviceId": "device:laptop-zh-0412",
                    "srcIp": "192.0.2.45",
                    "dstIp": "198.51.100.20",
                    "dstPort": 445,
                    "app": "SMB",
                    "policyId": 88,
                    "action": "accept",
                    "sessions": 4,
                    "lastSeen": "2026-10-27T07:36:00",
                    "ruleId": "firewall_rule:fw-zh-01-88",
                },
                {
                    "deviceId": "device:laptop-zh-0412",
                    "srcIp": "192.0.2.45",
                    "dstIp": "198.51.100.10",
                    "dstPort": 8080,
                    "app": "HTTPS",
                    "policyId": 12,
                    "action": "accept",
                    "sessions": 9,
                    "lastSeen": "2026-10-27T07:37:00",
                    "ruleId": "firewall_rule:fw-zh-01-12",
                },
            ],
            "rules": [
                {
                    "entityId": "firewall_rule:fw-zh-01-12",
                    "policyId": 12,
                    "name": "Office-Clients-to-Proxy",
                    "firewall": "fw-zh-01",
                    "srcZones": ["Office-Clients"],
                    "dstZones": ["DMZ-Proxy"],
                    "sources": ["Office-Clients-Net"],
                    "destinations": ["Proxy-ZH"],
                    "services": ["PROXY"],
                    "action": "accept",
                    "hitCount": 120344,
                    "comments": "Web access only through the proxy",
                    "provenance": {
                        "requestTicketId": None,
                        "businessOwnerId": None,
                        "technicalOwnerGroupId": "network-security",
                        "reason": "Baseline policy",
                    },
                    "provenanceLink": None,
                    "orphaned": True,
                    "paths": [1],
                },
                {
                    "entityId": "firewall_rule:fw-zh-01-88",
                    "policyId": 88,
                    "name": "Office-Clients-to-Srv-Finance-SMB",
                    "firewall": "fw-zh-01",
                    "srcZones": ["Office-Clients"],
                    "dstZones": ["Srv-Finance"],
                    "sources": ["Office-Clients-Net"],
                    "destinations": ["FS-ZH01"],
                    "services": ["SMB"],
                    "action": "accept",
                    "hitCount": 5821,
                    "lastHit": "2026-10-27T07:36:00Z",
                    "comments": "FW-REQ-31402: Finance only. Opened to all clients until FSSO is live.",
                    "provenance": {
                        "requestTicketId": "FW-REQ-31402",
                        "businessOwnerId": "msteiner",
                        "technicalOwnerGroupId": "network-security",
                        "reason": "Finance staff need SMB access to FS-ZH01. Temporarily opened to all office clients until FSSO is live.",
                        "nextReviewAt": "2023-03-14T09:12:00Z",
                    },
                    "provenanceLink": {
                        "objectId": "firewall_rule:fw-zh-01-88",
                        "requestTicketId": "FW-REQ-31402",
                    },
                    "orphaned": False,
                    "paths": [0],
                },
            ],
            "devicesWithoutIp": [],
        },
    },
    {
        "kind": "email",
        "status": "ok",
        "source": "defender-office",
        "fetchedAt": "2026-10-27T07:44:00Z",
        "data": {
            "sources": [
                {
                    "connectorId": "defender-office",
                    "status": "ok",
                    "fetchedAt": "2026-10-27T07:44:00Z",
                    "message": None,
                }
            ],
            "notFound": [],
            "messages": [
                {
                    "mailId": "mail:7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13",
                    "message": {
                        "networkMessageId": "7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13",
                        "senderFromAddress": "billing@invoices-portal.example",
                        "recipientEmailAddress": "jmeier@privatbank.example",
                        "subject": "Offene Rechnung 2026-10 / Outstanding invoice",
                        "receivedDateTime": "2026-10-27T07:31:00Z",
                        "deliveryAction": "Delivered",
                        "latestDeliveryLocation": "Inbox",
                        "authentication": {"spf": "pass", "dkim": "none", "dmarc": "fail"},
                        "attachments": [
                            {
                                "fileName": "Rechnung_2026-10.zip",
                                "sha256": "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261",
                            }
                        ],
                    },
                }
            ],
            "campaign": [
                {
                    "mailId": "mail:7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13",
                    "sender": "billing@invoices-portal.example",
                    "recipient": "jmeier@privatbank.example",
                    "subject": "Offene Rechnung 2026-10 / Outstanding invoice",
                    "receivedDateTime": "2026-10-27T07:31:00Z",
                    "deliveryAction": "Delivered",
                    "latestDeliveryLocation": "Inbox",
                    "onThisTicket": True,
                },
                {
                    "mailId": "mail:c2e95b17-8d3a-4f60-b1e4-7a9d2c5f8e30",
                    "sender": "billing@invoices-portal.example",
                    "recipient": "tmuster@privatbank.example",
                    "subject": "Offene Rechnung 2026-10 / Outstanding invoice",
                    "receivedDateTime": "2026-10-27T07:31:05Z",
                    "deliveryAction": "Delivered",
                    "latestDeliveryLocation": "Inbox",
                    "onThisTicket": False,
                },
            ],
        },
    },
    {
        "kind": "sandbox",
        "status": "ok",
        "source": "anyrun",
        "fetchedAt": "2026-10-27T07:44:00Z",
        "data": {
            "sources": [
                {
                    "connectorId": "anyrun",
                    "status": "ok",
                    "fetchedAt": "2026-10-27T07:44:00Z",
                    "message": None,
                }
            ],
            "verdict": "malicious",
            "notAnalysed": [],
            "reports": [
                {
                    "fileId": "file:3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261",
                    "sha256": "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261",
                    "report": {
                        "verdict": "malicious",
                        "score": 100,
                        "threatName": "VaultLeech Stealer",
                        "environment": "win11-x64",
                        "completedAt": "2026-10-27T07:41:00Z",
                        "mainObject": {
                            "filename": "Rechnung_2026-10.zip",
                            "sha256": "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261",
                            "type": "zip",
                        },
                        "tags": ["stealer", "cve-2025-0411"],
                        "mitre": [{"id": "T1566.001", "name": "Spearphishing Attachment"}],
                        "droppedFiles": [
                            {
                                "filename": "Rechnung_2026-10.pdf.exe",
                                "sha256": "e4a92c7f1b5d3086a2e4c9f71b5d3a08e6c2a4f9d1b7e305c8a2e6f4d0b9c713",
                            }
                        ],
                        "network": {
                            "dns": [{"domain": "update-check.example", "ip": "203.0.113.47"}],
                            "connections": [
                                {"ip": "203.0.113.47", "port": 443, "protocol": "https"}
                            ],
                        },
                    },
                }
            ],
        },
    },
    {
        "kind": "identity_risk",
        "status": "ok",
        "source": "entra-id",
        "fetchedAt": "2026-10-27T07:44:00Z",
        "data": {
            "sources": [
                {
                    "connectorId": "entra-id",
                    "status": "ok",
                    "fetchedAt": "2026-10-27T07:44:00Z",
                    "message": None,
                }
            ],
            "riskLevel": "high",
            "notFound": [],
            "users": [
                {
                    "userId": "user:jmeier",
                    "riskLevel": "high",
                    "riskState": "atRisk",
                    "user": {
                        "displayName": "Jana Meier",
                        "userPrincipalName": "jmeier@privatbank.example",
                        "department": "Finance ZH",
                    },
                    "risk": {"riskDetail": "leakedCredentials"},
                    "riskySignIns": 1,
                    "signIns": [
                        {
                            "id": "si-0001",
                            "createdDateTime": "2026-10-27T07:58:00Z",
                            "appDisplayName": "Office 365 Exchange Online",
                            "ipAddress": "203.0.113.88",
                            "location": {"city": "Unknown"},
                            "status": {"errorCode": 50126},
                            "riskLevelDuringSignIn": "high",
                        }
                    ],
                }
            ],
        },
    },
    {
        "kind": "vulnerabilities",
        "status": "degraded",
        "source": "tenable",
        "fetchedAt": "2026-10-27T07:44:00Z",
        "message": "tenable: no answer within 12 s",
        "data": {
            "sources": [
                {
                    "connectorId": "tenable",
                    "status": "degraded",
                    "fetchedAt": "2026-10-27T07:44:00Z",
                    "message": None,
                }
            ],
            "summary": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
            "exploitable": 1,
            "notFound": [],
            "devices": [
                {
                    "deviceId": "device:laptop-zh-0412",
                    "findings": [
                        {
                            "pluginId": 214185,
                            "pluginName": "7-Zip < 24.09 Mark-of-the-Web Bypass (CVE-2025-0411)",
                            "cve": ["CVE-2025-0411"],
                            "entityId": "vulnerability:cve-2025-0411",
                            "installedVersion": "24.07",
                            "fixedVersion": "24.09",
                            "severity": "high",
                            "vpr": 8.4,
                            "exploitAvailable": True,
                            "lastFound": "2026-10-20T02:14:00Z",
                        }
                    ],
                }
            ],
        },
    },
    {
        "kind": "access",
        "status": "ok",
        "source": "active-directory",
        "fetchedAt": "2026-10-27T07:44:00Z",
        "data": {
            "sources": [
                {
                    "connectorId": "active-directory",
                    "status": "ok",
                    "fetchedAt": "2026-10-27T07:44:00Z",
                    "message": None,
                }
            ],
            "notFound": [],
            "users": [
                {
                    "userId": "user:jmeier",
                    "account": {
                        "displayName": "Jana Meier",
                        "department": "Finance ZH",
                        "title": "Accountant",
                        "enabled": True,
                    },
                    "groups": [
                        {
                            "groupId": "group:gg-zh-office-users",
                            "groupName": "GG-ZH-Office-Users",
                            "grantedByRequestId": "ACC-REQ-27760",
                            "provenanceLink": {
                                "objectId": "group:gg-zh-office-users:member:jmeier",
                                "requestTicketId": "ACC-REQ-27760",
                            },
                            "orphaned": False,
                        },
                        {
                            "groupId": "group:gg-zh-finance",
                            "groupName": "GG-ZH-Finance",
                            "grantedByRequestId": "ACC-REQ-29815",
                            "provenanceLink": {
                                "objectId": "group:gg-zh-finance:member:jmeier",
                                "requestTicketId": "ACC-REQ-29815",
                            },
                            "orphaned": False,
                        },
                        {
                            "groupId": "group:gg-fs-zh01-finance-rw",
                            "groupName": "GG-FS-ZH01-Finance-RW",
                            "grantedByRequestId": "ACC-REQ-30551",
                            "provenanceLink": {
                                "objectId": "group:gg-fs-zh01-finance-rw:member:jmeier",
                                "requestTicketId": "ACC-REQ-30551",
                            },
                            "orphaned": False,
                        },
                    ],
                    "resources": [
                        {
                            "resourceId": "share:fs-zh01-finance",
                            "name": "FS-ZH01 Finance",
                            "rights": "read-write",
                            "viaGroupId": "group:gg-fs-zh01-finance-rw",
                            "grantedByRequestId": "ACC-REQ-30551",
                            "provenanceLink": {
                                "objectId": "group:gg-fs-zh01-finance-rw:member:jmeier",
                                "requestTicketId": "ACC-REQ-30551",
                            },
                            "dataOwnerId": "rhuber",
                        }
                    ],
                }
            ],
        },
    },
]
