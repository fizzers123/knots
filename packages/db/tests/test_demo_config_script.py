"""scripts/demo_config.py and config/ (CF-023, FT-093): the demo content is the shipped
baseline byte for byte, its access suite passes on it and names the cases a missing GP-009
breaks, and the demo repository gets the same commits every time: RBAC's two, then one
baseline commit per other domain."""

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest
from knots.repository import LocalGitRepository

from vibesoar_api.config import content
from vibesoar_contracts.config import ConfigDeploy, ConfigDomainId, justification_valid
from vibesoar_policy.config.compiler import baseline_documents, compile_baseline, compile_rbac
from vibesoar_policy.config.suite import AccessSuite, load_suites, run_suites
from vibesoar_policy.config.sweep import guardrail_sweep
from vibesoar_policy.config.yaml_safe import read_yaml

ROOT = Path(__file__).resolve().parents[3]
CONFIG = ROOT / "config"
RBAC = CONFIG / "rbac"
GP_009 = {
    "l1-reads-any-fw-request",
    "l1-watches-fw-request",
    "l1-reads-any-fw-change",
    "l1-reads-any-rule-recertification",
    "l2-reads-confidential-with-clearance",
}


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "demo_config", ROOT / "scripts" / "demo_config.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["demo_config"] = module
    spec.loader.exec_module(module)
    return module


def _suites() -> tuple[AccessSuite, ...]:
    return load_suites({p.stem: p.read_bytes() for p in sorted((RBAC / "tests").glob("*.yaml"))})


def _documents() -> dict[str, bytes]:
    return {p.stem: p.read_bytes() for p in sorted(RBAC.glob("*.yaml"))}


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo), *args],  # noqa: S607 - git from PATH
        capture_output=True,
        text=True,
        check=True,
        env={"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(repo)},
    )
    return done.stdout.strip()


def test_the_documents_are_the_shipped_baseline_byte_for_byte() -> None:
    assert _documents() == dict(baseline_documents())
    assert compile_rbac(_documents()).sha256() == compile_baseline().sha256()


def test_the_access_suite_passes_on_the_baseline() -> None:
    suites = _suites()
    result = run_suites(compile_baseline().policy, suites)
    assert result.passed, result.failed_case_ids
    assert result.cases_total >= 60
    assert len(result.pinned_case_ids) >= 10
    assert {s.suite for s in suites} >= {
        "soc-firewall-read",
        "staff-portal",
        "four-eyes",
        "client-data",
        "canary-items",
        "admin-and-auditor",
    }


def test_every_case_says_why_and_names_the_reason_of_a_denial() -> None:
    for path in sorted((RBAC / "tests").glob("*.yaml")):
        loaded = read_yaml(path.stem, path.read_bytes())
        assert isinstance(loaded, dict)
        assert loaded["why"]
        cases = loaded["cases"]
        assert isinstance(cases, list)
        for case in cases:
            assert isinstance(case, dict)
            assert case.get("why"), (path.name, case["id"])
            if case["expect"] == "deny":
                assert case.get("reason"), (path.name, case["id"])


def test_without_gp_009_the_suite_fails_with_the_named_cases() -> None:
    documents = _documents()
    roles = documents["roles"].decode()
    start = roles.index("    readByTicketType:")
    end = roles.index("  analyst_l2:")
    documents["roles"] = (roles[:start] + roles[end:]).encode()
    result = run_suites(compile_rbac(documents).policy, _suites())
    assert set(result.failed_case_ids) == GP_009
    assert result.failed_pinned_case_ids == ("l1-reads-any-fw-request",)
    assert {f.reason for f in result.failures} == {"out_of_scope"}


def test_the_demo_change_c14_passes_the_suite_and_the_guardrails() -> None:
    demo_config = _script()
    documents = _documents()
    attributes = documents["attributes"].decode()
    assert demo_config.HR_BEFORE in attributes
    documents["attributes"] = attributes.replace(
        demo_config.HR_BEFORE, demo_config.HR_AFTER, 1
    ).encode()
    changed = compile_rbac(documents)
    assert changed.sha256() != compile_baseline().sha256()
    assert run_suites(changed.policy, _suites()).passed
    assert guardrail_sweep(changed.policy).passed


def test_admin1_deploys_v2_with_a_justification_and_no_work_item() -> None:
    """BD-001: the deploy body is the commit and a valid justification; the script raises
    and reads no work item (a platform admin reads none)."""
    demo_config = _script()
    assert justification_valid(demo_config.JUSTIFICATION)
    body = ConfigDeploy(
        commit_sha="c" * 40, justification=demo_config.JUSTIFICATION, note=demo_config.NOTE
    )
    assert body.justification == demo_config.JUSTIFICATION
    source = (ROOT / "scripts" / "demo_config.py").read_text(encoding="utf-8")
    for gone in ("SVC-REQ", "TicketCreate", "mutations.create", "REQUESTER_ID"):
        assert gone not in source


def test_every_step_binds_the_version_prod_runs() -> None:
    """G10, CF-040: the script calls the services outside a request, so it binds the RBAC
    version in force itself; every record it writes carries ``policyVersion``."""
    source = (ROOT / "scripts" / "demo_config.py").read_text(encoding="utf-8")
    assert "bind_policy_version(" in source
    assert "unbind_policy_version(token)" in source


def test_the_demo_repository_gets_the_baseline_then_the_change(tmp_path: Path) -> None:
    """The demo version 2 changes are AN-011 compliance, AN-032 connectors and detection;
    AN-051's compliance demo version 3 comes on top of the others. The last three domains
    are AN-012's privacy (breach handling's version 1), AN-021's insider case guardrails
    and AN-074's lint.

    FT-093: every other domain's commit holds exactly the files of its version 1, so a sync
    lists it as the domain's baseline commit and registers no version. The first commit
    holds exactly the files of version 1 (the API's baseline), so the change is version 2
    with a parent to diff against. A second run is idempotent, and the same content gives
    the same commits."""
    demo_config = _script()
    repo = tmp_path / "flows-repo"
    demo_config.ensure_repository(repo)
    assert (repo / ".git" / demo_config.FLOWS_MARKER).is_file()
    made = demo_config.commit_content(repo, CONFIG)
    assert made.baseline is not None
    assert made.change is not None
    others = [d for d in ConfigDomainId if d is not ConfigDomainId.RBAC]
    assert list(made.domains) == others
    changes = list(demo_config.V2_CHANGES)
    assert list(made.changes) == changes
    assert made.v3 is not None
    assert made.head == made.v3
    assert others[-3] is ConfigDomainId.PRIVACY
    assert others[-2] is ConfigDomainId.INSIDER
    assert others[-1] is ConfigDomainId.LINT
    log = _git(repo, "log", "--format=%H %an <%ae> %s").splitlines()
    assert log == [
        f"{made.v3} Platform Admin <admin1@privatbank.example> {demo_config.V3_CHANGE.message}",
        *(
            f"{made.changes[d]} Platform Admin <admin1@privatbank.example> "
            f"{demo_config.V2_CHANGES[d].message}"
            for d in reversed(changes)
        ),
        *(
            f"{made.domains[d]} Platform Admin <admin1@privatbank.example> "
            f"{demo_config.domain_message(d)}"
            for d in reversed(others)
        ),
        f"{made.change} Platform Admin <admin1@privatbank.example> {demo_config.CHANGE_MESSAGE}",
        f"{made.baseline} Platform Admin <admin1@privatbank.example> "
        f"{demo_config.BASELINE_MESSAGE}",
    ]
    for domain in others:
        files = content.read_files(LocalGitRepository(repo), domain, made.domains[domain])
        assert files.content_sha256 == content.baseline_files(domain).content_sha256, domain
        assert not files.suites, "a suite would make it a change (version 2)"
    baseline = content.read_files(LocalGitRepository(repo), ConfigDomainId.RBAC, made.baseline)
    assert baseline.content_sha256 == content.baseline_files(ConfigDomainId.RBAC).content_sha256
    assert _git(repo, "show", f"{made.baseline}:config/README.md")
    change = content.read_files(LocalGitRepository(repo), ConfigDomainId.RBAC, made.change)
    assert set(change.suites) == {p.stem for p in (RBAC / "tests").glob("*.yaml")}
    assert demo_config.HR_AFTER.encode() in change.documents["attributes"]
    assert demo_config.change_commit(repo) == made.change
    again = demo_config.commit_content(repo, CONFIG)
    assert (again.baseline, again.change, again.head, again.domains, again.changes) == (
        None,
        None,
        made.head,
        {},
        {},
    )
    assert again.v3 is None
    other = tmp_path / "other"
    demo_config.ensure_repository(other)
    assert demo_config.commit_content(other, CONFIG).head == made.head


def test_the_breach_rules_are_laid_over_prods_rbac_not_a_rolled_back_head(
    tmp_path: Path,
) -> None:
    """AN-090: 13-config promotes a version without GP-009 and rolls it back, so PROD runs
    C14 again while git's HEAD keeps the withdrawal (its suite expects GP-009's cases to
    be denied). The breach version is C14 plus the breach and insider rules, so it is laid
    over PROD's commit: its suite passes, and a second run commits nothing."""
    demo_config = _script()
    repo = tmp_path / "flows-repo"
    demo_config.ensure_repository(repo)
    c14 = demo_config.commit_content(repo, CONFIG).change
    assert c14 is not None
    roles = repo / "config" / "rbac" / "roles.yaml"
    roles.write_text(roles.read_text().replace("firewall_request: global", "", 1))
    suite = repo / "config" / "rbac" / "tests" / "soc-firewall-read.yaml"
    suite.write_text(suite.read_text() + "# the withdrawal's cases\n")
    extra = repo / "config" / "rbac" / "tests" / "withdrawn-only.yaml"
    extra.write_text("cases: []\n")
    demo_config._git(repo, "add", "--", "config/rbac")
    demo_config._git(repo, "commit", "-q", "-m", "config/rbac: withdraw GP-009")
    made = demo_config.commit_breach_rules(repo, CONFIG, c14)
    assert made is not None
    for path in ("config/rbac/tests/soc-firewall-read.yaml",):
        assert _git(repo, "show", f"{made}:{path}") == _git(repo, "show", f"{c14}:{path}")
    listed = _git(repo, "ls-tree", "-r", "--name-only", made, "config/rbac/tests/")
    assert "config/rbac/tests/withdrawn-only.yaml" not in listed.splitlines()
    documents, suites = demo_config.breach_documents(CONFIG)
    for name, data in documents.items():
        assert _git(repo, "show", f"{made}:config/rbac/{name}.yaml") == data.decode().strip()
    for name in suites:
        assert f"config/rbac/tests/{name}" in listed.splitlines()
    assert demo_config.commit_breach_rules(repo, CONFIG, c14) is None


def test_a_repository_of_before_gets_the_other_domains(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A demo repository made before FT-093 (config/rbac only, and before AN-032's version 2
    changes) gets the other domains on top, and its RBAC commits stay as they were."""
    demo_config = _script()
    every = demo_config.OTHER_DOMAINS
    source = tmp_path / "config"
    shutil.copytree(RBAC, source / "rbac")
    repo = tmp_path / "flows-repo"
    demo_config.ensure_repository(repo)
    with monkeypatch.context() as before_ft093:
        before_ft093.setattr(demo_config, "OTHER_DOMAINS", ())
        before_ft093.setattr(demo_config, "V2_CHANGES", {})
        before = demo_config.commit_content(repo, source)
    assert before.domains == {}
    made = demo_config.commit_content(repo, CONFIG)
    assert (made.baseline, made.change) == (None, None)
    assert list(made.domains) == list(every)
    assert list(made.changes) == list(demo_config.V2_CHANGES)
    assert made.v3 is not None
    assert demo_config.change_commit(repo) == before.change


def test_only_the_shipped_baseline_of_every_domain_is_committed(tmp_path: Path) -> None:
    demo_config = _script()
    source = tmp_path / "config"
    shutil.copytree(CONFIG, source)
    policies = source / "sla" / "policies.yaml"
    policies.write_text(policies.read_text().replace("minutes: 240", "minutes: 480", 1))
    repo = tmp_path / "flows-repo"
    demo_config.ensure_repository(repo)
    with pytest.raises(demo_config.SetupError, match="sla is not the shipped baseline"):
        demo_config.commit_content(repo, source)
    assert not _git(repo, "rev-list", "--all"), "nothing is committed, RBAC neither"


def test_it_commits_on_top_of_the_flows(tmp_path: Path) -> None:
    """The flows stay; AN-074's lint is the eighth domain after rbac."""
    demo_config = _script()
    repo = tmp_path / "flows-repo"
    demo_config.ensure_repository(repo)
    (repo / "flows").mkdir()
    (repo / "flows" / "x.txt").write_text("a flow\n")
    _git(repo, "add", "-A")
    _git(
        repo,
        "-c",
        "user.name=Platform Admin",
        "-c",
        "user.email=admin1@privatbank.example",
        "commit",
        "-q",
        "-m",
        "a flow",
    )
    made = demo_config.commit_content(repo, CONFIG)
    assert _git(repo, "rev-list", "--count", "HEAD") == str(
        3 + len(made.domains) + len(made.changes) + (made.v3 is not None)
    )
    assert len(made.domains) == 8
    assert _git(repo, "show", f"{made.head}:flows/x.txt") == "a flow"


def test_only_the_shipped_baseline_is_committed(tmp_path: Path) -> None:
    demo_config = _script()
    source = tmp_path / "config"
    (source / "rbac" / "tests").mkdir(parents=True)
    for path in RBAC.glob("*.yaml"):
        (source / "rbac" / path.name).write_bytes(path.read_bytes())
    for path in (RBAC / "tests").glob("*.yaml"):
        (source / "rbac" / "tests" / path.name).write_bytes(path.read_bytes())
    roles = source / "rbac" / "roles.yaml"
    roles.write_text(roles.read_text().replace("maxActionRisk: medium", "maxActionRisk: high", 1))
    repo = tmp_path / "flows-repo"
    demo_config.ensure_repository(repo)
    with pytest.raises(demo_config.SetupError, match="not the shipped baseline"):
        demo_config.commit_content(repo, source)
    assert not _git(repo, "rev-list", "--all")


def test_a_folder_that_is_not_a_repository_is_left_alone(tmp_path: Path) -> None:
    demo_config = _script()
    folder = tmp_path / "somewhere"
    folder.mkdir()
    (folder / "file.txt").write_text("mine\n")
    with pytest.raises(demo_config.SetupError, match="not touching it"):
        demo_config.ensure_repository(folder)


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://vibesoar:secret-value@db.example:5432/vibesoar",
        "postgresql://vibesoar:secret-value@127.0.0.1/vibesoar?hostaddr=192.0.2.10",
    ],
)
def test_refuses_a_database_that_is_not_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    demo_config = _script()
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", url)
    repo = tmp_path / "flows-repo"
    assert demo_config.main(["--repository", str(repo)]) == 2
    err = capsys.readouterr().err
    assert "local demo databases only" in err
    assert "secret-value" not in err
    assert not repo.exists()


def test_demo_version_2_is_version_1_with_its_own_documents(tmp_path: Path) -> None:
    """Each change compiles and passes its guardrails. AN-011: compliance holds the three
    privacy regimes over version 1, with the bank's suites and the privacy clocks, and
    version 1's documents unchanged byte for byte."""
    from vibesoar_policy.config.domains import spec_for

    demo_config = _script()
    repo = tmp_path / "flows-repo"
    demo_config.ensure_repository(repo)
    made = demo_config.commit_content(repo, CONFIG)
    for domain, sha in made.changes.items():
        files = content.read_files(LocalGitRepository(repo), domain, sha)
        assert files.documents == demo_config.v2_documents(CONFIG, domain), domain
        assert files.content_sha256 != content.baseline_files(domain).content_sha256
        suites = demo_config.v2_suites(CONFIG, domain)
        assert set(files.suites) == {Path(name).stem for name in suites}, domain
        compiled = spec_for(domain).compile(files.documents)
        assert spec_for(domain).guardrails(compiled).failure_count == 0
        assert demo_config.v2_commit(repo, domain) == sha
        assert _git(repo, "show", "--format=%P", "-s", sha) != ""
    connectors = content.read_files(
        LocalGitRepository(repo), ConfigDomainId.CONNECTORS, made.changes[ConfigDomainId.CONNECTORS]
    )
    assert b"taxii-cti:" in connectors.documents["instances"]
    detection = content.read_files(
        LocalGitRepository(repo), ConfigDomainId.DETECTION, made.changes[ConfigDomainId.DETECTION]
    )
    assert set(detection.documents) == {"guardrails", "standing", "cti"}
    compliance = content.read_files(
        LocalGitRepository(repo), ConfigDomainId.COMPLIANCE, made.changes[ConfigDomainId.COMPLIANCE]
    )
    shipped = spec_for(ConfigDomainId.COMPLIANCE).baseline_documents()
    privacy = {"regime-fadp-art24", "regime-gdpr-art33", "regime-gdpr-art34"}
    assert set(compliance.documents) == set(shipped) | privacy
    assert all(compliance.documents[name] == data for name, data in shipped.items())
    assert set(compliance.suites) == {"reporting-clocks", "control-coverage", "privacy-clocks"}


def test_demo_version_3_is_demo_version_2_with_the_notice_flags(tmp_path: Path) -> None:
    """AN-051: one commit on top of compliance's demo version 2, its two documents over
    version 2's, the suites unchanged; it compiles and passes every guardrail."""
    from vibesoar_policy.config.domains import spec_for

    demo_config = _script()
    repo = tmp_path / "flows-repo"
    demo_config.ensure_repository(repo)
    made = demo_config.commit_content(repo, CONFIG)
    assert made.v3 is not None
    assert demo_config.v3_commit(repo) == made.v3
    domain = ConfigDomainId.COMPLIANCE
    version_2 = content.read_files(LocalGitRepository(repo), domain, made.changes[domain])
    version_3 = content.read_files(LocalGitRepository(repo), domain, made.v3)
    assert version_3.documents == demo_config.v3_documents(CONFIG)
    assert {n for n in version_3.documents if version_3.documents[n] != version_2.documents[n]} == {
        "regime-fadp-art24",
        "regime-gdpr-art34",
    }
    assert version_3.suites == version_2.suites
    assert b"satisfiedByNotice: true" in version_3.documents["regime-fadp-art24"]
    assert b"satisfiedByNotice" not in version_2.documents["regime-fadp-art24"]
    compiled = spec_for(domain).compile(version_3.documents)
    assert spec_for(domain).guardrails(compiled).failure_count == 0
    assert made.changes[domain] in _git(repo, "rev-list", made.v3).splitlines()


def test_a_compliance_changed_by_hand_gets_no_demo_version_3(tmp_path: Path) -> None:
    demo_config = _script()
    repo = tmp_path / "flows-repo"
    demo_config.ensure_repository(repo)
    made = demo_config.commit_content(repo, CONFIG)
    assert made.v3 is not None
    _git(repo, "-c", "user.name=x", "-c", "user.email=x@x.example", "revert", "--no-edit", made.v3)
    regime = repo / "config" / "compliance" / "regime-fadp-art24.yaml"
    regime.write_text(regime.read_text() + "# by hand\n")
    _git(repo, "-c", "user.name=x", "-c", "user.email=x@x.example", "commit", "-qam", "by hand")
    head = _git(repo, "rev-parse", "HEAD")
    assert demo_config.commit_v3(repo, CONFIG) is None
    assert _git(repo, "rev-parse", "HEAD") == head


def test_a_domain_changed_by_hand_gets_no_demo_version_2(tmp_path: Path) -> None:
    demo_config = _script()
    repo = tmp_path / "flows-repo"
    demo_config.ensure_repository(repo)
    demo_config.commit_content(repo, CONFIG)
    providers = repo / "config" / "connectors" / "instances.yaml"
    providers.write_text(providers.read_text() + "# by hand\n")
    _git(repo, "-c", "user.name=x", "-c", "user.email=x@x.example", "commit", "-qam", "by hand")
    head = _git(repo, "rev-parse", "HEAD")
    assert demo_config.commit_v2(repo, CONFIG) == {}
    assert _git(repo, "rev-parse", "HEAD") == head


def test_the_owners_are_the_domains_owner_teams_in_the_demo_realm() -> None:
    from vibesoar_api.config.settings import ConfigApiSettings, owner_for

    demo_config = _script()
    settings = ConfigApiSettings()
    changes = [*demo_config.V2_CHANGES.items(), (demo_config.V3_DOMAIN, demo_config.V3_CHANGE)]
    for domain, change in changes:
        owner = owner_for(settings, domain)
        assert owner.group in demo_config.realm_groups(change.owner), domain
        assert change.owner_role.value == owner.role.value, domain
        assert justification_valid(change.justification)
        ConfigDeploy(commit_sha="0" * 40, justification=change.justification)
    assert demo_config.realm_groups("nobody") == frozenset()
    assert demo_config.realm_groups("sbrunner", Path("/nonexistent")) == frozenset()
