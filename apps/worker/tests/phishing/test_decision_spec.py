"""The catalog of KNOTS Simple Phishing Triage (SM-014): registered for ``phishing_triage``,
fail closed, every shipped finding inside it, and a text for each key in the web catalog."""

import re
from pathlib import Path

from knots.decisions import check_point, validate_record
from knots.protocol import RecordKind
from knots.testing import Flow, Lookups

from vibesoar_contracts.decisions import DECISION_POINTS, FallbackMode, VerdictRecord
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_worker.flows import decisions
from vibesoar_worker.phishing import decision_spec

ROOT = Path(__file__).resolve().parents[4]
FLOW = ROOT / "flows" / "simple-phishing-triage" / "flow.ipynb"
WEB_MESSAGES = ROOT / "apps" / "web" / "src" / "phishing" / "messages.ts"
WEB_KINDS = ROOT / "apps" / "web" / "src" / "phishing" / "verdict.ts"


def test_the_spec_is_registered_and_the_point_fails_closed() -> None:
    """Fail closed: never a Python verdict."""
    spec = decisions.spec_for(DecisionPoint.PHISHING_TRIAGE)
    assert spec.finding_kinds == decision_spec.FINDING_KINDS
    assert spec.message_keys == {f"phishing.finding.{k}" for k in decision_spec.FINDING_KINDS}
    assert spec.default is None
    assert DECISION_POINTS[DecisionPoint.PHISHING_TRIAGE].fallback is FallbackMode.FAIL_CLOSED


def test_the_test_pipeline_inputs_are_synthetic_and_decided_inside_the_catalog() -> None:
    spec = decisions.spec_for(DecisionPoint.PHISHING_TRIAGE)
    items = decisions.synthetic_items(DecisionPoint.PHISHING_TRIAGE)
    assert [i.subject for i in items] == [s for s, _ in decision_spec.SYNTHETIC_INPUTS]
    assert all(i.subject.endswith(".example") for i in items)
    lookups = Lookups(entities=dict(decision_spec.SYNTHETIC_LOOKUPS.entities))
    batch = [i.model_dump(mode="json", by_alias=True) for i in items]
    result = Flow.load(FLOW).run(batch, lookups=lookups)
    verdicts: dict[str, str] = {}
    for raw in result.verdicts:
        record = validate_record(RecordKind.VERDICT, raw)
        assert isinstance(record, VerdictRecord)
        check_point(DecisionPoint.PHISHING_TRIAGE, record)
        assert decisions.catalog_problems(spec, record) == ()
        verdicts[record.subject] = record.verdict.value
    assert list(verdicts.values()) == ["malicious", "clean", "unknown"]


def test_the_web_catalog_has_a_text_for_every_finding() -> None:
    texts = set(re.findall(r'"(phishing\.finding\.[a-z_]+)"', WEB_MESSAGES.read_text()))
    assert texts >= decision_spec.MESSAGE_KEYS
    kinds = set(re.findall(r'^  "([a-z_]+)",$', WEB_KINDS.read_text(), flags=re.MULTILINE))
    assert kinds == decision_spec.FINDING_KINDS
