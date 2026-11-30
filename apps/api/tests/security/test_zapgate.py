"""The gate on real ZAP reports (review M5)."""

import json
from datetime import date
from pathlib import Path

import pytest

from vibesoar_api.security.zapgate import ZapExceptions, ZapReport, evaluate, main

from .conftest import REPO

EXCEPTIONS = REPO / "apps" / "api" / "src" / "vibesoar_api" / "security" / "scanners"
TODAY = date(2026, 10, 30)


def report(*alerts: tuple[str, str]) -> dict[str, object]:
    """ZAP traditional JSON: strings everywhere, as ZAP writes it."""
    return {
        "@version": "2.17.0",
        "site": [
            {
                "@name": "http://127.0.0.1:8000",
                "alerts": [
                    {"pluginid": plugin, "alert": f"Alert {plugin}", "riskcode": risk, "count": "1"}
                    for plugin, risk in alerts
                ],
            }
        ],
    }


def exceptions(*entries: dict[str, object]) -> ZapExceptions:
    return ZapExceptions.model_validate({"exception": list(entries)})


ACCEPTED = {
    "plugin": "10098",
    "reason": "Documented and accepted for the demo",
    "accepted_by": "CISO office",
    "expires": date(2027, 3, 31),
}


def test_low_and_informational_alerts_pass() -> None:
    parsed = ZapReport.model_validate(report(("10035", "1"), ("10109", "0")))
    assert evaluate(parsed, exceptions(), TODAY) == []


def test_a_medium_alert_fails_without_an_exception() -> None:
    parsed = ZapReport.model_validate(report(("10038", "2")))
    assert len(evaluate(parsed, exceptions(), TODAY)) == 1


def test_a_documented_medium_exception_passes() -> None:
    parsed = ZapReport.model_validate(report(("10098", "2")))
    assert evaluate(parsed, exceptions(ACCEPTED), TODAY) == []


def test_an_expired_exception_fails_again() -> None:
    parsed = ZapReport.model_validate(report(("10098", "2")))
    assert evaluate(parsed, exceptions(ACCEPTED), date(2027, 4, 1))


def test_a_high_alert_fails_even_with_an_exception() -> None:
    parsed = ZapReport.model_validate(report(("10098", "3")))
    failures = evaluate(parsed, exceptions(ACCEPTED | {"plugin": "10098"}), TODAY)
    assert failures
    assert "cannot be excepted" in failures[0]


@pytest.mark.parametrize(
    "entry",
    [
        {**ACCEPTED, "reason": "short"},
        {k: v for k, v in ACCEPTED.items() if k != "accepted_by"},
        {k: v for k, v in ACCEPTED.items() if k != "expires"},
        {**ACCEPTED, "plugin": "*"},
        {**ACCEPTED, "extra": "field"},
    ],
)
def test_incomplete_exceptions_are_refused(entry: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="validation error"):
        exceptions(entry)


def test_the_committed_exceptions_file_is_valid() -> None:
    assert (
        main(
            [
                "zapgate",
                _write_report(report(("10035", "1"))),
                str(EXCEPTIONS / "zap-exceptions.toml"),
            ]
        )
        == 0
    )


def test_main_fails_closed_on_a_missing_or_broken_report(tmp_path: Path) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    toml = str(EXCEPTIONS / "zap-exceptions.toml")
    assert main(["zapgate", str(tmp_path / "missing.json"), toml]) == 1
    assert main(["zapgate", str(broken), toml]) == 1
    assert main(["zapgate", _write_report({"no": "site"}), toml]) == 1
    assert main(["zapgate"]) == 2


def test_main_fails_on_a_medium_alert() -> None:
    toml = str(EXCEPTIONS / "zap-exceptions.toml")
    assert main(["zapgate", _write_report(report(("10038", "2"))), toml]) == 1


def _write_report(data: dict[str, object]) -> str:
    import tempfile

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(data, handle)
        return handle.name
