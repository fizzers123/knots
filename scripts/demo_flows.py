"""Demo setup of the notebook flows (KN-031): a flows repository and every flow in PROD.

    uv run python scripts/demo_flows.py [--repository var/flows-repo] [--source flows]

Local development only (``make demo-flows``; ``scripts/demo_reset.sh`` runs it after the
seed). It refuses a database that libpq would not reach on 127.0.0.1, localhost or ::1
(``host``, ``hostaddr`` and ``service`` URL parameters included), and one without the
demo marker that the reset sets (LR-9, ``vibesoar_demo_stories.live.adapters``).

1. **Repository.** Builds the demo git repository (the local mock of ``FlowRepository``,
   ADR 0011) at ``--repository``, outside this repository's history: one commit per flow
   of ``--source`` (its notebook, its test, its ``scenarios/`` and its ``DATA_FILES``),
   then one commit with the automation rules' scenarios (``flows/automations/``),
   authored and committed by ``admin1 <admin1@privatbank.example>``, with fixed dates,
   so the same flows always give the same commit SHAs. A folder that exists is replaced
   only if this script created it (a marker in its ``.git``).
2. **PROD.** As admin1: sync, the test of every new version in the flow sandbox (as the
   worker's ``vibesoar.flows.test_version``), deploy to TEST and one TEST pipeline run on
   the synthetic batches (``vibesoar.flows.run_test_pipeline``), then the version's
   scenario runs on TEST (LV-012, ``vibesoar_worker.flows.scenarios.execute_runs``: each
   in a child process with a scratch database). As admin2: promote to PROD with the
   hashes confirmed; the promotion gate checks every step (L8; a first promotion needs
   no shadow run). As admin1: enable.
3. **TEST.** One newer commit by admin1 (the description of ``defender-xdr``), synced,
   tested, deployed to TEST, run there and its scenarios passed, but not promoted. As
   admin1: a shadow run of it is started; the worker compares it on the next PROD
   batches of Defender XDR (``VIBESOAR_FLOWS_SHADOW_BATCHES``, 3). The demo shows TEST
   next to PROD, the shadow diff and the promote button for admin2 once the shadow run
   has its batches; nothing fakes them.

**The bank's lint rules** (AN-071, AN-074, AN-098): the promotion gate lints with the
``lint`` version in PROD, which this process loads once with the configuration runtime's
own loader and binds as the API binds it for a request
(``vibesoar_api.content_lint_bank.process.prod_lint``, reported in ``config_loads`` as
``api:demo-flows:<pid>``). Never the shipped baseline in its place (ADR 0017 G16): without
a loadable version every promotion is refused ``lint_config_unavailable`` and the run says
which step brings the rules.

The steps go through the service layer of the API (``vibesoar_api.flows.service``) with
an explicit principal built from the seeded user, not over HTTP (which needs an OIDC
session with MFA). The policy and the database triggers check every step as they do for
a request: the promoter is another platform admin, never the author or the deployer,
the test passed at 100 % and the last TEST run was clean. Each step is audited as the
user it names, with the note or reason "Demo setup (make demo-flows)". The worker steps
run as the worker does (system scope); the sandbox needs Linux with Landlock (ABI 6+)
and seccomp.

Idempotent on a database it already set up: known commits are not registered again,
flows in PROD and versions in TEST are left as they are. The jobs that sync and deploy
queue for the worker find the tests done (a tested version keeps its report) and at most
run the version still in TEST once more on the TEST pipeline.
"""

import argparse
import asyncio
import json
import os
import shutil
import subprocess
import sys
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from knots.repository import FLOW_ID, NOTEBOOK, TEST
from sqlalchemy import Connection, event, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session, SessionTransaction

from vibesoar_api.authz import apply_row_security
from vibesoar_api.content_lint_bank.process import prod_lint, why_unbound
from vibesoar_api.flows import service
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.content_tests import (
    ScenarioRunCreate,
    ScenarioRunQuery,
    ScenarioRunStatus,
    ShadowRunCreate,
    ShadowRunQuery,
    ShadowRunStatus,
)
from vibesoar_contracts.enums import Role
from vibesoar_contracts.flows import (
    Flow,
    FlowDeploy,
    FlowPromote,
    FlowToggle,
    FlowVersion,
    FlowVersionStatus,
)
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import APP_ROLE, SystemScopedSession
from vibesoar_db.settings import DbSettings
from vibesoar_demo_stories.live.adapters import NotLocalError, require_demo_database
from vibesoar_worker.flows import pipeline, store
from vibesoar_worker.flows.runner import FlowRunner, RepositorySettings
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.scenarios import execute_runs

ROOT: Final = Path(__file__).resolve().parents[1]
MARKER: Final = "knots-demo-flows"
FOLDER: Final = "flows"
SCENARIOS: Final = "scenarios"
AUTOMATIONS: Final = "automations"
AUTHOR: Final = ("Platform Admin", "admin1@privatbank.example")
AUTHOR_ID: Final = "admin1"
PROMOTER_ID: Final = "admin2"
NOTE: Final = "Demo setup (make demo-flows)"
FIRST_COMMIT: Final = datetime.fromisoformat("2026-10-19T08:00:00+02:00")
TWEAK_FLOW: Final = "defender-xdr"
TWEAK_AT: Final = datetime.fromisoformat("2026-10-29T16:20:00+01:00")
TWEAK_SENTENCE: Final = " Evidence of other types (mailboxes, files) is skipped."
DATA_FILES: Final = {"simple-detection": ("README.md", "rules")}
"""Readable files and folders next to a flow, committed with it (SM-013: the README and
the rules of KNOTS Simple Detection as YAML; the version runs the same rules from its
parameters cell)."""
LINT_WAIT_SECONDS: Final = 90.0
"""How long the ``lint`` version in PROD may take to load in this process: the audit writer
chains the record of its activation within seconds."""
LINT_PROCESS: Final = "api:demo-flows"
"""This process in ``config_loads`` (with its pid): it calls the API's gates in process."""
LINT_FROM: Final = (
    "make demo-capabilities, the reset's step config (scripts/demo_config.py) or the API's "
    "first start brings lint version 1 to PROD"
)


class SetupError(Exception):
    """The demo setup cannot go on; the message says why (never a secret)."""


def _git(repo: Path, *args: str, when: datetime | None = None) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
        "GIT_AUTHOR_NAME": AUTHOR[0],
        "GIT_AUTHOR_EMAIL": AUTHOR[1],
        "GIT_COMMITTER_NAME": AUTHOR[0],
        "GIT_COMMITTER_EMAIL": AUTHOR[1],
    }
    if when is not None:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = when.isoformat()
    done = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [  # noqa: S607 - git from PATH, like knots.repository
            "git",
            "-C",
            str(repo),
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            *args,
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if done.returncode != 0:
        raise SetupError(f"git {args[0]} failed in {repo}: {done.stderr.strip()[:300]}")
    return done.stdout.strip()


def source_flows(source: Path) -> list[str]:
    """Flow folders of ``source`` with both files, in name order."""
    return sorted(
        p.name
        for p in source.iterdir()
        if p.is_dir()
        and FLOW_ID.match(p.name)
        and (p / NOTEBOOK).is_file()
        and (p / TEST).is_file()
    )


def _flow_name(notebook: Path) -> str:
    loaded = json.loads(notebook.read_text(encoding="utf-8"))
    name = (
        loaded.get("metadata", {}).get("knots", {}).get("name")
        if isinstance(loaded, dict)
        else None
    )
    return str(name) if name else notebook.parent.name


def _ignore_var(target: Path) -> None:
    """``var/`` of this repository ignores itself, so the nested demo repository and the
    notebook samples never show up in ``git status``."""
    var = ROOT / "var"
    if target.is_relative_to(var):
        var.mkdir(exist_ok=True)
        ignore = var / ".gitignore"
        if not ignore.exists():
            ignore.write_text(
                "# Local demo state (make demo-flows, make notebooks)\n*\n", encoding="utf-8"
            )


def build_repository(target: Path, source: Path) -> list[str]:
    """A fresh demo repository with one commit per flow; returns the flow ids."""
    flows = source_flows(source)
    if not flows:
        raise SetupError(f"no flows in {source}")
    if target.exists():
        if not (target / ".git" / MARKER).is_file() and any(target.iterdir()):
            raise SetupError(f"{target} exists and was not created by this script; not touching it")
        shutil.rmtree(target)
    _ignore_var(target)
    target.mkdir(parents=True)
    _git(target, "-c", "init.defaultBranch=main", "init", "-q")
    (target / ".git" / MARKER).write_text("created by scripts/demo_flows.py\n", encoding="utf-8")
    for index, flow_id in enumerate(flows):
        folder = target / FOLDER / flow_id
        folder.mkdir(parents=True)
        for name in (NOTEBOOK, TEST):
            shutil.copyfile(source / flow_id / name, folder / name)
        if (source / flow_id / SCENARIOS).is_dir():
            shutil.copytree(source / flow_id / SCENARIOS, folder / SCENARIOS)
        for data in DATA_FILES.get(flow_id, ()):
            if (source / flow_id / data).is_dir():
                shutil.copytree(source / flow_id / data, folder / data)
            else:
                shutil.copyfile(source / flow_id / data, folder / data)
        _git(target, "add", "--", f"{FOLDER}/{flow_id}")
        message = f"{flow_id}: {_flow_name(folder / NOTEBOOK)}"
        _git(target, "commit", "-q", "-m", message, when=_commit_time(index))
    if (source / AUTOMATIONS).is_dir():
        shutil.copytree(source / AUTOMATIONS, target / FOLDER / AUTOMATIONS)
        _git(target, "add", "--", f"{FOLDER}/{AUTOMATIONS}")
        message = "automations: scenario tests of the automation rules"
        _git(target, "commit", "-q", "-m", message, when=_commit_time(len(flows)))
    return flows


def _commit_time(index: int) -> datetime:
    return FIRST_COMMIT.replace(minute=10 * index % 60, hour=FIRST_COMMIT.hour + index // 6)


def add_tweak(target: Path) -> str:
    """Admin1's newer commit: a sentence more in the description of ``defender-xdr``."""
    path = target / FOLDER / TWEAK_FLOW / NOTEBOOK
    notebook = json.loads(path.read_text(encoding="utf-8"))
    meta = notebook["metadata"]["knots"]
    description = str(meta["description"])
    if description.endswith(TWEAK_SENTENCE):
        raise SetupError(f"the description of {TWEAK_FLOW} has the demo sentence already")
    meta["description"] = description + TWEAK_SENTENCE
    path.write_text(
        json.dumps(notebook, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    _git(target, "add", "--", f"{FOLDER}/{TWEAK_FLOW}/{NOTEBOOK}")
    _git(
        target,
        "commit",
        "-q",
        "-m",
        f"{TWEAK_FLOW}: name the skipped evidence types",
        when=TWEAK_AT,
    )
    return _git(target, "rev-parse", "HEAD")


def database_url() -> str:
    """``VIBESOAR_DATABASE_URL`` (environment, else ``.env``): a local demo database only,
    checked on its effective connection parameters and its demo marker (LR-9)."""
    url = DbSettings().database_url.get_secret_value()
    try:
        require_demo_database(url)
    except NotLocalError as error:
        raise SetupError(f"{error}; the demo setup is for local demo databases only") from None
    return url


class AppRoleSession(Session):
    """A session whose every transaction works as ``app_rw``, like the API (the owner login
    of a local setup may ``SET ROLE app_rw``, see ``vibesoar_db.rls``)."""


class SystemAppRoleSession(SystemScopedSession):
    """The worker's sessions (system scope), as ``app_rw``."""


@event.listens_for(AppRoleSession, "after_begin")
@event.listens_for(SystemAppRoleSession, "after_begin")
def _app_role(session: Session, transaction: SessionTransaction, connection: Connection) -> None:
    connection.execute(text(f"SET LOCAL ROLE {APP_ROLE}"))


@dataclass
class Setup:
    sessions: async_sessionmaker[AsyncSession]
    runner: FlowRunner
    settings: FlowApiSettings
    author: Principal
    promoter: Principal
    problems: list[str]

    async def as_user[T](
        self, principal: Principal, step: Callable[[AsyncSession], Awaitable[T]]
    ) -> T:
        """One transaction as ``principal``, row level security applied as for a request."""
        async with self.sessions() as session, session.begin():
            await apply_row_security(session, principal)
            return await step(session)

    async def flow(self, flow_id: str) -> Flow:
        return await self.as_user(self.author, lambda s: service.get_flow(s, self.author, flow_id))

    async def sync(self) -> int:
        repository = self.settings.open()
        result = await self.as_user(
            self.author,
            lambda s: service.sync(s, self.author, repository, self.settings, datetime.now(UTC)),
        )
        async with self.runner.sessions() as session, session.begin():
            pending = await store.untested_versions(session, limit=500)
        for flow_id, number in pending:
            report = await self.runner.test_and_store(flow_id, number)
            if report is not None and not report.sufficient:
                first = report.summary.splitlines()[0][:200] if report.summary else ""
                outcome = "passed" if report.passed else "failed"
                self.problems.append(
                    f"{flow_id} v{number}: test {outcome}, "
                    f"coverage {report.coverage_percent:.2f} % ({first})"
                )
        return len(result.registered)

    async def deploy(self, flow_id: str, version: FlowVersion) -> bool:
        repository = self.settings.open()
        body = FlowDeploy(commit_sha=version.commit_sha, note=NOTE)
        try:
            await self.as_user(
                self.author,
                lambda s: service.deploy(
                    s, self.author, flow_id, version.version, body, repository, datetime.now(UTC)
                ),
            )
        except ApiError as error:
            self.problems.append(f"{flow_id} v{version.version}: deploy refused ({_reason(error)})")
            return False
        outcomes = await pipeline.run_test_pipeline(self.runner, only=(flow_id, version.version))
        for outcome in outcomes:
            run = outcome.record
            if run.rejected_count or run.status.value != "succeeded":
                self.problems.append(
                    f"{flow_id} v{version.version}: TEST run {run.status.value}, "
                    f"{run.input_count} in, {run.output_count} out, {run.rejected_count} rejected"
                    + (f" ({run.error_summary})" if run.error_summary else "")
                )
        if not outcomes:
            self.problems.append(f"{flow_id} v{version.version}: no synthetic TEST batch")
        return True

    async def scenarios(self, flow_id: str, version: FlowVersion) -> bool:
        """The version's scenario runs on TEST (as admin1), each in a child process with a
        scratch database, as the worker runs them. Skipped when they passed already."""
        query = ScenarioRunQuery(commit_sha=version.commit_sha, limit=200)
        page = await self.as_user(
            self.author,
            lambda s: service.list_scenario_runs(s, self.author, flow_id, version.version, query),
        )
        latest: dict[str, ScenarioRunStatus] = {}
        for run in sorted(page.items, key=lambda r: r.started_at):
            latest[run.scenario_id] = run.status
        if latest and all(s is ScenarioRunStatus.PASSED for s in latest.values()):
            return True
        repository = self.settings.open()
        body = ScenarioRunCreate(commit_sha=version.commit_sha)
        try:
            runs = await self.as_user(
                self.author,
                lambda s: service.start_scenario_runs(
                    s,
                    self.author,
                    flow_id,
                    version.version,
                    body,
                    repository,
                    self.settings,
                    datetime.now(UTC),
                ),
            )
        except ApiError as error:
            self.problems.append(
                f"{flow_id} v{version.version}: scenario runs refused ({_reason(error)})"
            )
            return False
        results = await execute_runs(
            self.runner.sessions,
            RepositorySettings(repository=self.settings.repository),
            [uuid.UUID(str(run.id)) for run in runs],
        )
        failed = [r for r in results if r.status is not ScenarioRunStatus.PASSED]
        for result in failed:
            self.problems.append(
                f"{flow_id} v{version.version}: scenario run {result.status.value}"
                + (f" ({result.error_summary})" if result.error_summary else "")
            )
        return not failed and len(results) == len(runs)

    async def shadow(self, flow_id: str, version: FlowVersion) -> str:
        """A shadow run of the TEST version on the next PROD batches, unless one is running
        or done. Started by admin2: since security review LR-2 the author and the deployer
        (admin1) may not start a shadow run of their own version. The worker's tap fills
        it; nothing here fakes a batch."""
        page = await self.as_user(
            self.promoter,
            lambda s: service.list_shadow_runs(
                s, self.promoter, flow_id, version.version, ShadowRunQuery()
            ),
        )
        for run in page.items:
            if run.status in (ShadowRunStatus.RUNNING, ShadowRunStatus.COMPLETED):
                return f"shadow run {run.status.value}, {run.batches} of {run.batches_planned}"
        body = ShadowRunCreate(commit_sha=version.commit_sha)
        try:
            run = await self.as_user(
                self.promoter,
                lambda s: service.start_shadow_run(
                    s, self.promoter, flow_id, version.version, body, datetime.now(UTC)
                ),
            )
        except ApiError as error:
            self.problems.append(
                f"{flow_id} v{version.version}: shadow run refused ({_reason(error)})"
            )
            return "no shadow run"
        return f"shadow run started for {run.batches_planned} PROD batches"

    async def promote(self, flow_id: str, version: FlowVersion) -> bool:
        repository = self.settings.open()
        body = FlowPromote(
            commit_sha=version.commit_sha,
            notebook_sha256=version.notebook_sha256,
            test_sha256=version.test_sha256,
            note=f"{NOTE}: reviewed the diff, the test and the report",
        )
        try:
            await self.as_user(
                self.promoter,
                lambda s: service.promote(
                    s, self.promoter, flow_id, version.version, body, repository, datetime.now(UTC)
                ),
            )
        except ApiError as error:
            self.problems.append(
                f"{flow_id} v{version.version}: promotion refused ({_reason(error)})"
            )
            return False
        return True

    async def enable(self, flow_id: str) -> None:
        body = FlowToggle(reason=NOTE)
        await self.as_user(
            self.author,
            lambda s: service.toggle(
                s, self.author, flow_id, body, enabled=True, now=datetime.now(UTC)
            ),
        )

    async def release(self, flow_id: str) -> None:
        """The first version of the flow in PROD, enabled (unless it is there already)."""
        flow = await self.flow(flow_id)
        if flow.prod_version is None:
            ready = [
                v
                for v in flow.versions
                if v.status in (FlowVersionStatus.TESTED, FlowVersionStatus.IN_TEST)
            ]
            if not ready:
                self.problems.append(f"{flow_id}: no tested version to deploy")
                return
            version = ready[0]
            if version.status is FlowVersionStatus.TESTED and not await self.deploy(
                flow_id, version
            ):
                return
            if not await self.scenarios(flow_id, version):
                return
            if not await self.promote(flow_id, version):
                return
            flow = await self.flow(flow_id)
        if not flow.enabled:
            await self.enable(flow_id)

    async def stage_newer(self, flow_id: str) -> str:
        """The newest version of the flow in TEST with its scenarios passed and a shadow
        run on PROD traffic, not promoted."""
        flow = await self.flow(flow_id)
        newest = max(flow.versions, key=lambda v: v.version)
        if newest.version == flow.prod_version:
            return "no newer version"
        if newest.status is FlowVersionStatus.TESTED:
            if not await self.deploy(flow_id, newest):
                return "not deployed"
        elif newest.status is not FlowVersionStatus.IN_TEST:
            self.problems.append(f"{flow_id} v{newest.version}: not tested, not deployed")
            return "not tested"
        if not await self.scenarios(flow_id, newest):
            return "scenarios failed"
        return await self.shadow(flow_id, newest)


def _reason(error: ApiError) -> str:
    reason = error.details.get("reason")
    return f"{error.status} {reason}" if reason else f"{error.status} {error.message}"


async def principal_of(sessions: async_sessionmaker[AsyncSession], user_id: str) -> Principal:
    """The seeded user as a principal; only an active platform admin."""
    async with sessions() as session, session.begin():
        user = await session.scalar(select(db.User).where(db.User.id == user_id))
    if user is None or not user.active or Role.PLATFORM_ADMIN.value not in user.roles:
        raise SetupError(
            f"{user_id} is not an active platform admin; seed the demo first (vs-db seed demo)"
        )
    return Principal(
        user_id=user.id,
        display_name=user.display_name,
        roles=frozenset(Role(r) for r in user.roles if r in Role.__members__.values()),
        session_id="demo-setup",
    )


def summary(flows: Sequence[Flow]) -> list[str]:
    lines = []
    for flow in flows:
        prod = next((v for v in flow.versions if v.version == flow.prod_version), None)
        test = next((v for v in flow.versions if v.version == flow.test_version), None)
        parts = [f"{flow.id:<22}"]
        parts.append(
            f"PROD v{prod.version} {prod.commit_sha[:10]} promoted by {prod.promoted_by}"
            if prod is not None
            else "PROD -"
        )
        if test is not None:
            parts.append(
                f"TEST v{test.version} {test.commit_sha[:10]} deployed by {test.deployed_by}"
            )
        parts.append("enabled" if flow.enabled else "disabled")
        lines.append("  ".join(parts))
    return lines


async def release_all(setup: Setup, repository: Path, flows: list[str]) -> None:
    """Steps 2 and 3, under the bank's lint rules."""
    registered = await setup.sync()
    sys.stdout.write(f"Synced as admin1: {registered} new versions, tested in the flow sandbox\n")
    for flow_id in flows:
        await setup.release(flow_id)
    if TWEAK_FLOW in flows:
        sha = add_tweak(repository)
        await setup.sync()
        staged = await setup.stage_newer(TWEAK_FLOW)
        sys.stdout.write(
            f"Newer commit {sha[:10]} of {TWEAK_FLOW} by admin1: in TEST, scenarios "
            f"passed, {staged}; waiting for admin2\n"
        )


async def run(url: str, repository: Path, flows: list[str]) -> int:
    engine = async_engine(url)
    try:
        sessions = async_sessionmaker(
            engine, expire_on_commit=False, sync_session_class=AppRoleSession
        )
        setup = Setup(
            sessions=sessions,
            runner=FlowRunner(
                async_sessionmaker(
                    engine, expire_on_commit=False, sync_session_class=SystemAppRoleSession
                ),
                FlowApiSettings(repository=repository).open(),
                SandboxSettings(),
            ),
            settings=FlowApiSettings(repository=repository),
            author=await principal_of(sessions, AUTHOR_ID),
            promoter=await principal_of(sessions, PROMOTER_ID),
            problems=[],
        )
        async with prod_lint(
            sessions,
            repository=str(repository),
            instance=f"{LINT_PROCESS}:{os.getpid()}",
            wait_seconds=LINT_WAIT_SECONDS,
        ) as snapshot:
            if snapshot.loaded is None:
                setup.problems.append(
                    f"lint: {why_unbound(snapshot)}; every promotion gate refuses "
                    f"lint_config_unavailable; {LINT_FROM}"
                )
            else:
                sys.stdout.write(
                    f"The bank's lint rules: {snapshot.loaded.label} in PROD, loaded and bound\n"
                )
            await release_all(setup, repository, flows)
        listed = await setup.as_user(setup.author, lambda s: service.list_flows(s, setup.author))
    finally:
        await engine.dispose()
    for line in summary(listed):
        sys.stdout.write(f"  {line}\n")
    for problem in setup.problems:
        sys.stderr.write(f"demo_flows: {problem}\n")
    return 1 if setup.problems else 0


def _scenario_databases_on_the_demo_server(url: str) -> None:
    """A laptop has one PostgreSQL: the scenario runs' scratch databases go on the demo
    database's own (local, guarded) server, which the scenario settings accept only when
    asked explicitly (security review LR-8). An explicit configuration wins."""
    os.environ.setdefault("VIBESOAR_SCENARIOS_SERVER_URL", url)
    os.environ.setdefault("VIBESOAR_SCENARIOS_LOCAL_SHARED_SERVER", "true")
    os.environ.setdefault("VIBESOAR_ENVIRONMENT", "local")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scripts/demo_flows.py", description=__doc__.splitlines()[0]
    )
    parser.add_argument("--repository", type=Path, default=ROOT / "var" / "flows-repo")
    parser.add_argument("--source", type=Path, default=ROOT / FOLDER)
    args = parser.parse_args(argv)
    repository = Path(args.repository).resolve()
    try:
        url = database_url()
        _scenario_databases_on_the_demo_server(url)
        flows = build_repository(repository, Path(args.source).resolve())
        sys.stdout.write(f"Demo flows repository: {repository} ({len(flows)} flows by admin1)\n")
        code = asyncio.run(run(url, repository, flows))
    except SetupError as error:
        sys.stderr.write(f"demo_flows: {error}\n")
        return 2
    configured = os.environ.get("VIBESOAR_FLOWS_REPOSITORY")
    if configured is None or Path(configured).resolve() != repository:
        sys.stdout.write(
            "The API and the worker must read this repository: "
            f"VIBESOAR_FLOWS_REPOSITORY={repository}\n"
            "(make dev: in .env; docker compose: see docs/runbook.md, 'Flows demo repository').\n"
        )
    return code


if __name__ == "__main__":
    sys.exit(main())
