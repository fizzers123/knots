"""FT-030 step 2b, without a database: the digest of a day's matches, the shadow decision of
the standing rules, and the readiness warning of the kill switch."""

import hashlib

import pytest

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_policy.config.detection.compiler import (
    baseline_documents,
    compile_baseline,
    compile_detection,
)
from vibesoar_policy.suppressions import MatchSignal
from vibesoar_worker.suppressions import SUPPRESSIONS_DISABLED, readiness_warnings, shadow
from vibesoar_worker.suppressions.sweep import digest


def test_the_digest_chains_the_sorted_match_ids() -> None:
    assert digest([3, 1, 2]) == hashlib.sha256(b"1\n2\n3").hexdigest()
    assert digest([1, 2, 3]) == digest([3, 2, 1])
    assert digest([1, 2]) != digest([1, 2, 3])


def _hunting() -> MatchSignal:
    return MatchSignal(
        source_id="sentinel",
        kind=SignalKind.ALERT,
        severity=SignalSeverity.INFORMATIONAL,
        title="Hunting query result",
        classification=Classification.INTERNAL,
        entity_ids=(),
    )


def test_the_shadow_counts_same_newly_visible_and_newly_suppressed() -> None:
    baseline = compile_baseline()
    text = baseline_documents()["standing"].decode()
    files = baseline_documents()
    files["standing"] = text[: text.index("  - id: sentinel-hunting-rules")].encode()
    candidate = compile_detection(files)
    other = MatchSignal(
        source_id="fortianalyzer",
        kind=SignalKind.ALERT,
        severity=SignalSeverity.MEDIUM,
        title="tcp_port_scan from 198.51.100.110",
        classification=Classification.CONFIDENTIAL,
        entity_ids=("device:prt-zh-01",),
    )
    found = shadow.decide([_hunting(), _hunting(), other], baseline, candidate)
    assert (found.same, found.newly_visible, found.newly_suppressed) == (1, 2, 0)
    back = shadow.decide([_hunting()], candidate, baseline)
    assert (back.newly_visible, back.newly_suppressed, back.decisions) == (0, 1, 1)
    assert shadow.decide([other], baseline, baseline).same == 1


def test_the_readiness_warning_follows_the_kill_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_SUPPRESSIONS_ENABLED", "true")
    assert readiness_warnings() == []
    monkeypatch.setenv("VIBESOAR_SUPPRESSIONS_ENABLED", "false")
    assert readiness_warnings() == [SUPPRESSIONS_DISABLED]
