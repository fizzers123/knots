"""CF-011: the baseline document reproduces today's rules exactly (ADR 0017 section 4).

- ``compile(baseline)`` equals the golden snapshot byte for byte, and ``BASELINE``;
- the compiled value (rules plus attributes) round-trips through its canonical JSON and is
  checked again on load;
- the two sources of the equivalence proof are each **the** baseline while a test runs
  (``conftest.py``), so the whole suite runs once per source.
"""

import hashlib
import json
from dataclasses import FrozenInstanceError, fields, replace
from pathlib import Path

import pytest
from policy_sources import BASELINE_DOCUMENT, CODE, rebind, source

from vibesoar_contracts.enums import Capability, Role
from vibesoar_policy import BASELINE, active_policy, engine, four_eyes, roles
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import (
    baseline_documents,
    compile_baseline,
    compile_rbac,
    load_compiled,
)
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail, RefusalReason
from vibesoar_policy.config.vocabulary import DOCUMENTS
from vibesoar_policy.policy_set import PolicySet

GOLDEN = Path(__file__).parent / "golden" / "policy-2026-11.json"


def test_compiled_baseline_equals_the_golden_snapshot_byte_for_byte() -> None:
    compiled = compile_rbac(baseline_documents())
    assert compiled.policy.to_json().encode() == GOLDEN.read_bytes()
    assert compiled.policy.sha256() == hashlib.sha256(GOLDEN.read_bytes()).hexdigest()


def test_compiled_baseline_equals_baseline_and_the_code_tables() -> None:
    compiled = compile_baseline().policy
    assert compiled == BASELINE
    assert compiled == PolicySet.from_json(GOLDEN.read_bytes())


def test_the_shipped_baseline_has_the_four_documents() -> None:
    assert set(baseline_documents()) == set(DOCUMENTS)


def test_compiling_is_deterministic() -> None:
    first = compile_rbac(baseline_documents())
    second = compile_rbac(baseline_documents())
    assert first is not second
    assert first == second
    assert first.to_json() == second.to_json()
    assert first.sha256() == second.sha256()


def test_the_attributes_are_compiled_too() -> None:
    attributes = compile_baseline().attributes
    assert set(attributes.teams) == {
        "soc-l1",
        "soc-l2",
        "soc-leads",
        "network-security",
        "iam",
        "insider-risk",
        "malware-analysis",
        "vulnerability-management",
        "service-desk",
    }
    assert attributes.teams["insider-risk"].capability is Capability.UEBA
    assert attributes.clearance_claim == "clearance"
    assert attributes.need_to_know["hr"].granted_to_teams == frozenset()
    assert attributes.need_to_know["hr"].roles == BASELINE.roles_with_need_to_know


def test_the_compiled_value_round_trips_and_is_checked_on_load() -> None:
    compiled = compile_baseline()
    loaded = load_compiled(compiled.to_json())
    assert loaded == compiled
    assert loaded.sha256() == compiled.sha256()
    assert compiled.to_json().endswith("\n")
    assert compiled.to_json().isascii()


def test_demo_version_2_changes_the_hash_but_not_the_rule_tables() -> None:
    """C14: ``needToKnow.hr.grantedToTeams: [insider-risk]`` is a real change of the
    version, so it has its own compiled hash, while the rule tables stay the same."""
    documents = baseline_documents()
    documents["attributes"] = documents["attributes"].replace(
        b"grantedToTeams: []", b"grantedToTeams: [insider-risk]"
    )
    v2 = compile_rbac(documents)
    assert v2.attributes.need_to_know["hr"].granted_to_teams == {"insider-risk"}
    assert v2.policy == compile_baseline().policy
    assert v2.sha256() != compile_baseline().sha256()


def test_a_tampered_compiled_value_is_refused_on_load() -> None:
    value = json.loads(compile_baseline().to_json())
    value["policy"]["rules"]["platform_admin"]["ticket.read"] = "global"
    with pytest.raises(ConfigRefusedError) as refused:
        load_compiled(json.dumps(value))
    assert [(r.path, r.reason, r.guardrail) for r in refused.value.refusals] == [
        (
            "roles.platform_admin.actions.ticket.read",
            RefusalReason.BUSINESS_DATA_FOR_ADMIN,
            Guardrail.G6,
        )
    ]


@pytest.mark.parametrize("text", ["", "{", "[]", '{"schemaVersion": 2}'])
def test_an_unreadable_compiled_value_is_refused_fail_closed(text: str) -> None:
    with pytest.raises(ConfigRefusedError) as refused:
        load_compiled(text)
    assert [(r.path, r.reason, r.guardrail) for r in refused.value.refusals] == [
        ("compiled", RefusalReason.NOT_ROUND_TRIP, Guardrail.G16)
    ]


def test_the_policy_source_is_the_baseline_while_a_test_runs(policy_source: str | None) -> None:
    assert policy_source is not None
    chosen = source(policy_source)
    assert active_policy() is chosen
    assert BASELINE is chosen
    assert engine.RULES is chosen.rules
    assert four_eyes.ROUTED_REQUIREMENTS is chosen.routed_requirements
    assert roles.ROLE_ORDER is chosen.role_order


def test_the_sources_are_two_objects_with_one_value() -> None:
    assert source(CODE) is not source(BASELINE_DOCUMENT)
    assert source(CODE) == source(BASELINE_DOCUMENT)
    assert source(CODE).to_json() == source(BASELINE_DOCUMENT).to_json()


def test_a_source_that_differs_from_baseline_is_refused() -> None:
    narrowed = replace(
        BASELINE, role_max_risk={Role.ANALYST_L1: BASELINE.role_max_risk[Role.ANALYST_L1]}
    )
    with pytest.raises(AssertionError, match="equivalence"):
        rebind(narrowed, lambda *_: None, [])


@pytest.mark.parametrize("name", [f.name for f in fields(CompiledRbac)])
def test_compiled_rbac_is_a_frozen_value(name: str) -> None:
    compiled = compile_baseline()
    with pytest.raises(FrozenInstanceError):
        setattr(compiled, name, getattr(compiled, name))
