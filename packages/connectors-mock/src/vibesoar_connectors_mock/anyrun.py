"""ANY.RUN interactive sandbox: analysis reports by hash, and file submission."""

import re
from datetime import datetime

from vibesoar_connector_sdk import InventoryItem, SecretsProvider
from vibesoar_connector_sdk.kinds import sandbox
from vibesoar_connector_sdk.kinds.sandbox import (
    SHA256,
    AnalysisQuery,
    SubmitFileParams,
)
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.base import (
    ActionOutcome,
    Clock,
    MockConnector,
    Payload,
    inventory_item,
    iso,
    json_list,
    utcnow,
)
from vibesoar_contracts.enums import Capability

DEMO_TASK_ID = "6a1f3c9e-2b7d-4e8a-9c41-5d0e7f2b8a63"


def demo_report(at: datetime) -> Payload:
    """The report for the phishing ZIP of SEC-INC-48213."""
    return {
        "taskId": DEMO_TASK_ID,
        "status": "done",
        "completedAt": iso(at),
        "environment": "win11-x64",
        "mainObject": {"filename": demo.ZIP_NAME, "sha256": demo.ZIP_SHA256, "type": "zip"},
        "verdict": "malicious",
        "score": 100,
        "threatName": f"{demo.MALWARE_FAMILY} Stealer",
        "tags": ["stealer", "cve-2025-0411", "motw-bypass"],
        "mitre": [
            {"id": "T1566.001", "name": "Spearphishing Attachment"},
            {"id": "T1553.005", "name": "Mark-of-the-Web Bypass"},
            {"id": "T1555.003", "name": "Credentials from Web Browsers"},
            {"id": "T1071.001", "name": "Web Protocols"},
        ],
        "droppedFiles": [{"filename": demo.EXE_NAME, "sha256": demo.EXE_SHA256}],
        "network": {
            "dns": [{"domain": demo.C2_DOMAIN, "ip": demo.C2_IP}],
            "connections": [{"ip": demo.C2_IP, "port": 443, "protocol": "https"}],
        },
        "iocs": [
            {"type": "ip", "value": demo.C2_IP},
            {"type": "domain", "value": demo.C2_DOMAIN},
            {"type": "sha256", "value": demo.EXE_SHA256},
        ],
        "reportRef": f"anyrun-report-{DEMO_TASK_ID}",
    }


class AnyRunMock(MockConnector):
    connector_id = "anyrun"
    product = "ANY.RUN Interactive Sandbox"
    capabilities = (Capability.SANDBOX,)
    reports: dict[str, Payload]
    """sha256 -> report."""

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        super().__init__(secrets=secrets, now=now)
        self.reports = {}

        self._add_action(
            self._kind_spec(sandbox.SUBMIT_FILE),
            SubmitFileParams,
            self._submit,
        )
        self._add_query("analysis", AnalysisQuery, self._q_analysis)

    def _inventory(self) -> list[InventoryItem]:
        return [
            inventory_item(
                f"file:{sha}",
                str(main["filename"]) if isinstance(main := report["mainObject"], dict) else sha,
                {
                    "verdict": report["verdict"],
                    "score": report["score"],
                    "threatName": report["threatName"],
                    "taskId": report["taskId"],
                },
            )
            for sha, report in self.reports.items()
        ]

    def _state(self) -> Payload:
        return {"reports": json_list(self.reports)}

    def _submit(self, params: SubmitFileParams, dry_run: bool) -> ActionOutcome:
        known = self.reports.get(params.sha256)
        if dry_run:
            if known:
                return ActionOutcome("report already exists; would return it")
            return ActionOutcome(f"would detonate {params.file_name} on {params.environment}")
        if known is not None:
            return ActionOutcome("existing report returned", known)
        index = len(self.reports) + 1
        report: Payload = {
            "taskId": f"00000000-0000-4000-8000-{index:012d}",
            "status": "done",
            "completedAt": iso(self._now()),
            "environment": params.environment,
            "mainObject": {"filename": params.file_name, "sha256": params.sha256},
            "verdict": "no_threats",
            "score": 0,
            "threatName": None,
            "tags": [],
            "mitre": [],
            "iocs": [],
        }
        self.reports[params.sha256] = report
        return ActionOutcome(f"analysis {report['taskId']} done: no threats detected", report)

    def _q_analysis(self, params: AnalysisQuery) -> list[Payload]:
        if params.sha256 is not None:
            report = self.reports.get(params.sha256)
            return [report] if report is not None else []
        return [r for r in self.reports.values() if r["taskId"] == params.task_id]

    def complete_demo_analysis(self, event_id: str, at: datetime) -> None:
        report = demo_report(at)
        self.reports[demo.ZIP_SHA256] = report
        self.emit(
            event_id,
            "analysis.completed",
            at,
            [demo.FILE_ZIP, demo.FILE_EXE, f"ip:{demo.C2_IP}", f"domain:{demo.C2_DOMAIN}"],
            report,
        )

    def add_report(
        self, event_id: str, sha256: str, at: datetime, report: Payload, entity_ids: list[str]
    ) -> bool:
        """Store a finished analysis of ``sha256`` (a story's file). ``False`` if known."""
        if not re.match(SHA256, sha256):
            msg = "sha256 must be 64 lower-case hex digits"
            raise ValueError(msg)
        if sha256 in self.reports:
            return False
        stored: Payload = {"completedAt": iso(at), "status": "done", **report}
        self.reports[sha256] = stored
        self.emit(event_id, "analysis.completed", at, [f"file:{sha256}", *entity_ids], stored)
        return True
