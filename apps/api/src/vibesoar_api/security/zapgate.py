"""Gate on an OWASP ZAP JSON report (VS-040 review M5).

    python -m vibesoar_api.security.zapgate REPORT.json EXCEPTIONS.toml

Exit 1 on any High alert, and on any Medium alert whose plugin is not in the exceptions
file or whose exception has expired. Low and informational alerts are listed only. The
report is ZAP's "traditional JSON" (``-J``); it is validated with Pydantic before use.
"""

import sys
import tomllib
from datetime import date
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

HIGH = 3
MEDIUM = 2
RISK_NAMES = {0: "Informational", 1: "Low", 2: "Medium", 3: "High"}


class ZapAlert(BaseModel):
    model_config = ConfigDict(extra="ignore")

    pluginid: str = Field(max_length=16)
    alert: str = Field(max_length=500)
    riskcode: int = Field(ge=0, le=3)
    count: int = 0


class ZapSite(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    name: str = Field(alias="@name", default="")
    alerts: list[ZapAlert] = Field(default_factory=list)


class ZapReport(BaseModel):
    model_config = ConfigDict(extra="ignore")

    site: list[ZapSite]


class ZapException(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plugin: str = Field(pattern=r"^\d{1,8}$")
    reason: str = Field(min_length=10)
    accepted_by: str = Field(min_length=2)
    expires: date


class ZapExceptions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    exception: list[ZapException] = Field(default_factory=list)


def evaluate(report: ZapReport, exceptions: ZapExceptions, today: date) -> list[str]:
    """Gate failures, one line each. Empty means the scan passes."""
    accepted = {e.plugin for e in exceptions.exception if e.expires >= today}
    failures: list[str] = []
    for site in report.site:
        for alert in site.alerts:
            label = f"{RISK_NAMES[alert.riskcode]} {alert.pluginid} {alert.alert} ({site.name})"
            if alert.riskcode >= HIGH:
                failures.append(f"{label}: High findings cannot be excepted")
            elif alert.riskcode == MEDIUM and alert.pluginid not in accepted:
                failures.append(f"{label}: not in the exceptions file")
    return failures


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        sys.stderr.write("usage: python -m vibesoar_api.security.zapgate REPORT EXCEPTIONS\n")
        return 2
    try:
        report = ZapReport.model_validate_json(Path(argv[1]).read_bytes())
        exceptions = ZapExceptions.model_validate(tomllib.loads(Path(argv[2]).read_text()))
    except (OSError, ValidationError, tomllib.TOMLDecodeError) as error:
        sys.stderr.write(f"zapgate: unreadable input ({type(error).__name__}); failing closed\n")
        return 1
    alerts = [a for s in report.site for a in s.alerts]
    for alert in sorted(alerts, key=lambda a: -a.riskcode):
        sys.stdout.write(f"{RISK_NAMES[alert.riskcode]:13} {alert.pluginid:>6} {alert.alert}\n")
    failures = evaluate(report, exceptions, date.today())
    for failure in failures:
        sys.stderr.write(f"FAIL {failure}\n")
    sys.stdout.write("ZAP gate: " + ("failed\n" if failures else "passed\n"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
