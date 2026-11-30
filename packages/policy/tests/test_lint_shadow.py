"""AN-074: the shadow report of a ``lint`` version, and the fail-closed readers.

The candidate's rules run over PROD's content, and the report counts, per content item and
severity, the bank findings with PROD's rules and with the candidate's. The lines carry
content ids and counts only, never a matched value; more items than the cap is refused.
The report becomes the impact report's extra lines, which the gate binds by hash. While
the bank's rules cannot load, a promotion is refused by name and sync and the editor show
a degraded note.
"""

import copy
import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime

import pytest
import yaml
from knots.lint import Content, notebook_bytes_content, script_content

from vibesoar_contracts.config import (
    ConfigDomainId,
    ConfigGateCheck,
    ConfigGateCheckName,
    ConfigGateRefusal,
    ConfigVersionStatus,
    ImpactArea,
    ImpactDirection,
)
from vibesoar_contracts.enums import Role
from vibesoar_contracts.lint_rules import LintRulesDocument
from vibesoar_policy.config.domains import diff_report
from vibesoar_policy.config.fence import fenced
from vibesoar_policy.config.gate import ConfigVersionFacts, ImpactFacts, config_promotion_allowed
from vibesoar_policy.config.lint import shadow
from vibesoar_policy.config.lint.active import (
    BANK_RULES_DEGRADED,
    LINT_UNAVAILABLE,
    BankRulesUnavailable,
    display_rules,
    promotion_rules,
    use_lint,
)
from vibesoar_policy.config.lint.compiled import CompiledLint
from vibesoar_policy.config.lint.compiler import baseline_documents, compile_baseline
from vibesoar_policy.config.lint.spec import LintSpec
from vibesoar_policy.config.lint.vocabulary import MAX_SHADOW_ITEMS
from vibesoar_policy.model import Actor

SINGLE_POLICY_SOURCE = True
D = ImpactDirection
HOST = "fs02.corp.example"
CREDENTIAL_LIKE = "fake-token-0123456789"
NOW = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)

SCRIPT_MD5 = (
    "import hashlib\n\nfrom knots.connector import ActionContext\n\n\n"
    "def run(ctx: ActionContext) -> None:\n"
    f'    ctx.request("machines_by_name", name="{HOST}")\n'
    "    ctx.result(key=hashlib.md5(b'x').hexdigest())\n"
)
SCRIPT_CLEAN = (
    "from knots.connector import ActionContext\n\n\n"
    "def run(ctx: ActionContext) -> None:\n"
    '    ctx.request("machines_by_name", name=ctx.params["name"])\n'
)


def flow(description: str | None) -> Content:
    knots: dict[str, str] = {"name": "Service context", "stage": "normalise"}
    if description is not None:
        knots["description"] = description
    notebook = {
        "cells": [
            {
                "cell_type": "code",
                "source": (
                    f'import knots\n\ntoken = "{CREDENTIAL_LIKE}"\nknots.fetch(knots.cursor())\n'
                ),
                "metadata": {},
                "outputs": [],
            }
        ],
        "metadata": {"knots": knots},
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    return notebook_bytes_content(json.dumps(notebook).encode(), "cmdb-service-context")


def item(item_id: str, content: Content, version: str = "1") -> shadow.ShadowItem:
    """An item whose bytes hash as ``<id> v<version>`` (the tests change a version)."""
    digest = hashlib.sha256(f"{item_id} v{version}".encode()).hexdigest()
    return shadow.ShadowItem(item_id, content, digest)


def items() -> list[shadow.ShadowItem]:
    return [
        item("defender-endpoint.endpoint_isolate", script_content(SCRIPT_MD5)),
        item("defender-endpoint.endpoint_release", script_content(SCRIPT_CLEAN)),
        item("cmdb-service-context", flow(None)),
        item("asset-context", flow("Adds the asset owner to each signal.")),
    ]


def candidate(edit: str) -> CompiledLint:
    """The baseline with one edit: ``drop-bl3``, ``bl4-blocking``, ``token-literal``."""
    doc = yaml.safe_load(baseline_documents()["rules"])
    rules = doc["rules"]
    if edit == "drop-bl3":
        doc["rules"] = [r for r in rules if r["id"] != "BL-3"]
    elif edit == "bl4-blocking":
        rules[3]["severity"] = "blocking"
    elif edit == "token-literal":
        added = copy.deepcopy(rules[2])
        added["id"] = "BL-6"
        added["title"] = "A token is written into the code"
        added["pattern"] = "fake-token-[0-9]+"
        rules.append(added)
    return CompiledLint(LintRulesDocument.model_validate_json(json.dumps(doc)))


def lines_of(prod: CompiledLint, cand: CompiledLint) -> list[tuple[str, str | None, str | None, D]]:
    found = shadow.shadow_lines(prod, cand, items())
    assert all(line.area is ImpactArea.LINT_SHADOW for line in found)
    return [(line.path, line.before, line.after, line.direction) for line in found]


def test_the_same_rules_add_nothing() -> None:
    report = shadow.shadow_report(compile_baseline(), compile_baseline(), items())
    assert report.lines() == []
    assert [(i.item_id, i.prod, i.candidate) for i in report.items] == [
        ("defender-endpoint.endpoint_isolate", (2, 0), (2, 0)),
        ("defender-endpoint.endpoint_release", (0, 0), (0, 0)),
        ("cmdb-service-context", (0, 1), (0, 1)),
        ("asset-context", (0, 0), (0, 0)),
    ]


def test_a_removed_rule_reports_the_findings_it_no_longer_adds() -> None:
    assert lines_of(compile_baseline(), candidate("drop-bl3")) == [
        ("content.action_script.defender-endpoint.endpoint_isolate.blocking", "2", "1", D.WIDER),
        ("totals.blocking", "2", "1", D.WIDER),
    ]


def test_a_raised_severity_moves_the_count_between_severities() -> None:
    assert lines_of(compile_baseline(), candidate("bl4-blocking")) == [
        ("content.legacy_flow.cmdb-service-context.blocking", "0", "1", D.NARROWER),
        ("content.legacy_flow.cmdb-service-context.warning", "1", "0", D.WIDER),
        ("totals.blocking", "2", "3", D.NARROWER),
        ("totals.warning", "1", "0", D.WIDER),
    ]


def test_a_new_rule_reports_per_item_how_many_findings_it_adds_without_quoting_them() -> None:
    report = shadow.shadow_report(compile_baseline(), candidate("token-literal"), items())
    assert [(i.item_id, i.added) for i in report.items] == [
        ("defender-endpoint.endpoint_isolate", 0),
        ("defender-endpoint.endpoint_release", 0),
        ("cmdb-service-context", 1),
        ("asset-context", 1),
    ]
    found = report.lines()
    assert [(line.path, line.before, line.after) for line in found] == [
        ("content.legacy_flow.cmdb-service-context.blocking", "0", "1"),
        ("content.legacy_flow.asset-context.blocking", "0", "1"),
        ("totals.blocking", "2", "4"),
    ]
    text = json.dumps([line.model_dump(mode="json") for line in found])
    assert CREDENTIAL_LIKE not in text
    assert HOST not in text
    assert "fake-token" not in text


def test_the_knots_findings_are_not_counted() -> None:
    noisy = item("broken", script_content("import socket\n"))
    report = shadow.shadow_report(compile_baseline(), compile_baseline(), [noisy])
    assert report.items[0].prod == (0, 0)


def test_more_items_than_the_cap_is_refused_never_cut_short() -> None:
    many = [item(f"item-{n}", script_content(SCRIPT_CLEAN)) for n in range(MAX_SHADOW_ITEMS + 1)]
    with pytest.raises(shadow.ShadowTooLargeError):
        shadow.shadow_report(compile_baseline(), compile_baseline(), many)


def test_an_item_is_named_by_a_content_id_and_listed_once() -> None:
    with pytest.raises(ValueError, match="content id"):
        item(HOST + "/x", script_content(SCRIPT_CLEAN))
    twice = [items()[0], items()[0]]
    with pytest.raises(ValueError, match="twice"):
        shadow.shadow_report(compile_baseline(), compile_baseline(), twice)


def test_the_report_is_the_impact_reports_extra_lines_bound_by_its_hash() -> None:
    spec = LintSpec()
    prod, cand = compile_baseline(), candidate("token-literal")
    shadowed = shadow.shadow_report(prod, cand, items())
    extra = shadowed.lines()
    report = diff_report(
        spec,
        impact_id="00000000-0000-4000-8000-000000000074",
        version=2,
        against_version=1,
        before=prod,
        after=cand,
        now=NOW,
        extra_lines=extra,
        shadow_coverage=shadowed.coverage,
    )
    assert report.domain is ConfigDomainId.LINT
    assert report.shadow_coverage == shadowed.coverage
    areas = [line.area for line in report.diff]
    assert areas[0] is ImpactArea.LINT_RULE
    assert areas.count(ImpactArea.LINT_SHADOW) == len(extra) == 3
    assert report.narrower
    assert not report.people
    without = diff_report(
        spec,
        impact_id="00000000-0000-4000-8000-000000000074",
        version=2,
        against_version=1,
        before=prod,
        after=cand,
        now=NOW,
        extra_lines=extra,
    )
    assert without.report_sha256 != report.report_sha256, "the coverage is hashed too"


def test_without_a_loaded_version_a_promotion_is_refused_by_name() -> None:
    refused = promotion_rules()
    assert isinstance(refused, BankRulesUnavailable)
    assert refused.reason == LINT_UNAVAILABLE == "lint_config_unavailable"


def test_inside_a_job_where_the_domain_is_down_a_promotion_is_refused_too() -> None:
    with use_lint(compile_baseline()), fenced({ConfigDomainId.LINT}):
        assert isinstance(promotion_rules(), BankRulesUnavailable)
        degraded = display_rules()
        assert degraded.rules is None
        assert degraded.degraded == BANK_RULES_DEGRADED


def test_without_a_loaded_version_sync_and_the_editor_show_a_degraded_note() -> None:
    shown = display_rules()
    assert shown.rules is None
    assert shown.degraded == BANK_RULES_DEGRADED == "bank_rules_unavailable"
    assert shown.version_sha256 is None


def test_with_the_version_loaded_both_read_the_bank_rules() -> None:
    compiled = compile_baseline()
    with use_lint(compiled):
        allowed = promotion_rules()
        assert not isinstance(allowed, BankRulesUnavailable)
        rules, sha = allowed
        assert rules is compiled.rule_set
        assert sha == compiled.sha256()
        shown = display_rules()
        assert shown.rules is compiled.rule_set
        assert shown.degraded is None
        assert shown.version_sha256 == compiled.sha256()


def test_the_coverage_counts_what_was_read_per_kind() -> None:
    coverage = shadow.shadow_report(compile_baseline(), compile_baseline(), items()).coverage
    assert [(k.kind, k.read, k.not_covered, k.reason) for k in coverage.kinds] == [
        ("notebook", 0, 0, None),
        ("legacy_flow", 2, 0, None),
        ("action_script", 2, 0, None),
        ("playbook", 0, 0, None),
    ]
    assert coverage.not_covered == 0


def test_what_cannot_be_read_is_counted_never_left_out() -> None:
    gap = shadow.NotCovered("notebook", 2, "notebook_chain_unknown")
    report = shadow.shadow_report(compile_baseline(), compile_baseline(), items(), [gap])
    notebook = report.coverage.kinds[0]
    assert (notebook.kind, notebook.not_covered, notebook.reason) == (
        "notebook",
        2,
        "notebook_chain_unknown",
    )
    assert report.coverage.not_covered == 2
    other = shadow.NotCovered("playbook", 1, "no_bank_kind")
    kinds = shadow.coverage_of(items(), [other]).kinds
    assert (kinds[-1].kind, kinds[-1].not_covered) == ("playbook", 1)


def test_the_digest_changes_with_any_item_and_not_with_the_order() -> None:
    first = shadow.digest_of(items())
    assert shadow.digest_of(list(reversed(items()))) == first
    changed = [*items()[:3], item("asset-context", flow("Adds the asset owner."), "2")]
    assert shadow.digest_of(changed) != first
    assert shadow.digest_of(items()[:3]) != first
    renamed = [*items()[:3], replace(items()[3], item_id="asset-context-2")]
    assert shadow.digest_of(renamed) != first


def test_an_item_carries_the_hash_of_its_bytes() -> None:
    with pytest.raises(ValueError, match="SHA-256"):
        shadow.ShadowItem("asset-context", flow(None), "not-a-hash")


def _facts(report_digest: str | None, current: str | None) -> ConfigVersionFacts:
    return ConfigVersionFacts(
        domain=ConfigDomainId.LINT,
        version=2,
        commit_sha="a" * 40,
        compiled_sha256="b" * 64,
        status=ConfigVersionStatus.IN_TEST,
        author_id="admin1",
        prod_version=1,
        impact=ImpactFacts(
            sha256="c" * 64,
            against_version=1,
            directory_synced_at=None,
            narrower=True,
            content_digest=report_digest,
        ),
        current_content_digest=current,
    )


def _impact_check(facts: ConfigVersionFacts) -> ConfigGateCheck:
    subject = Actor(user_id="admin2", roles=frozenset({Role.PLATFORM_ADMIN}))
    result = config_promotion_allowed(subject, facts)
    return next(c for c in result.checks if c.name is ConfigGateCheckName.IMPACT_REVIEWED)


def test_a_report_over_another_content_set_is_stale_at_the_gate() -> None:
    digest = shadow.digest_of(items())
    changed = shadow.digest_of([*items()[:3], item("asset-context", flow(None), "2")])
    assert _impact_check(_facts(digest, digest)).passed
    stale = _impact_check(_facts(digest, changed))
    assert not stale.passed
    assert stale.refusal is ConfigGateRefusal.IMPACT_STALE
    missing = _impact_check(_facts(None, digest))
    assert missing.refusal is ConfigGateRefusal.IMPACT_STALE, "a report without a digest"


def test_another_domain_reads_no_content_set() -> None:
    assert _impact_check(_facts(None, None)).passed
