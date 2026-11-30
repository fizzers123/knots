"""Demo setup of the connector definitions (CN-024): ``connectors/`` in the flows
repository and every shipped definition as version 1 in PROD; with ``--changes`` the
first two real changes of ADR 0018 (K16, CN-031) in TEST.

    uv run python scripts/demo_connectors.py [--repository var/flows-repo] [--source connectors]
    uv run python scripts/demo_connectors.py --changes [--no-world]

Local development only (``make demo-connectors``; ``scripts/demo_reset.sh`` runs it as
the step ``connectors``, after the flows demo and before the stack starts). It refuses a
database that libpq would not reach on 127.0.0.1, localhost or ::1 and one without the
demo marker of the reset (LR-9), as ``scripts/demo_config.py`` does.

1. **Repository.** One commit by ``admin1 <admin1@privatbank.example>`` with a fixed date
   on top of the demo flows repository (``--repository``, built by ``demo_flows.py``;
   created empty with its marker when missing): ``connectors/`` as it ships, byte for
   byte (``--source`` must hold exactly the shipped baseline, ``VIBESOAR_CONNECTOR_
   BASELINE_DIR``, or nothing is committed): the 17 definitions with their scenarios and
   fixtures, and the folder's README. ADR 0018 section 9: version 1 in git, so the first
   change (CN-031) has a parent to diff against.
2. **Version 1 in PROD**, an explicit step: the baseline activation of CN-020
   (``vibesoar_api.connector_content.activation.ensure_baseline``, actor KNOTS, one
   ``connector.baseline_activated`` per definition), unless a version runs in PROD
   already. The reset runs this before the stack starts, so every process finds version 1
   active from its first poll. The API's start hook
   (``VIBESOAR_CONNECTOR_CONTENT_BASELINE_ON_START``, on in compose) does the same for a
   stack started without the reset; both are idempotent under one advisory lock, so
   whichever runs second activates nothing ("already active"). The worker's canary
   watcher gives each activation its round of dry-run canaries once canaries are on again
   (the reset's ``finish`` step).
3. **Sync** as ``admin1``: the commit holds exactly the shipped files, so it is the
   baseline's own content and registers no new version (CN-020); the sync is audited
   (``connector.versions_synced``).

Without ``--changes`` nothing else (the reset's step ``connectors``).

**``--changes``** (CN-031, K16), on a running stack after the reset, after the three steps
above:

4. **The mock world's PROD** gets Defender XDR in its native shape (``POST /_world/prod/
   native``, the admin token of ``VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE`` at
   ``VIBESOAR_MOCK_WORLD_URL``; ``--no-world`` skips it): version 1 and version 2 then
   read the same alerts, so the read shadow compares like with like. A reset of the mock
   world switches it back (``VIBESOAR_MOCK_WORLD_NATIVE``, none by default).
5. **Two commits by ``admin1``**, one per change, on top of version 1: the folder as it is
   in the repository with the documents of ``scripts/demo_connectors/<id>/`` over it
   (``defender-xdr``: the Graph mapping, its fixture and one more scenario;
   ``defender-endpoint``: ``endpoint.isolate`` as the script with its test, fixtures and
   two more scenarios). Every other file stays version 1's.
6. **Sync** as ``admin1``: version 2 of each, validated.
7. **Deploy to TEST** as ``admin1``, each with its justification (K15, BD-001): the
   worker starts the generated checks and the scenarios, and for ``defender-xdr`` the read
   shadow against PROD.

The promotions are the demo's (``e2e/operators/connectors.op.ts``): ``admin2`` promotes
``defender-xdr`` v2 after the read shadow; ``sbrunner`` approves ``endpoint.isolate`` v2
as the owner team (CISO office), then ``admin2`` promotes it.

Every step goes through the service layer of the API with an explicit principal built
from the seeded user, as a request would; the policy and the database triggers check each
step. Reports name ids, versions, hashes and reason codes only.

**``--optional``** (AN-090, the reset's ``finish``, on the running stack): the demo's CTI
source. The optional definitions ``taxii-cti`` (the reading account, ADR 0030 CT1) and
``taxii-cti-publish`` (the push collection's own writer, CT6) are never activated at
first start (``OPTIONAL_CONNECTORS``); here they run the same life cycle as every
definition, as the people of the demo:

8. **One commit by admin1** of both folders as they ship (``--source``), byte for byte, on
   top of the repository, and the push into the stack's content repository
   (``DEMO_CONTENT_PUSH``, fast-forward).
9. **Sync** as admin1: version 1 of each, validated; the worker runs their tests.
10. **Deploy to TEST** as admin1 with the justification; the worker runs the generated
    checks and the author scenarios against the mock world's TAXII servers. A first
    version has no PROD to shadow against (the gate says so).
11. **The owner approval** by ``sbrunner`` (CISO office) where the gate asks for it (the
    writer's ``cti.publish_objects`` is an action), bound to the hashes. Team membership
    comes from the IdP only (KNOTS keeps the groups of a person's last sign-in): until
    ``sbrunner`` has signed in, the writer waits in TEST, reported, and demo-play's last
    step (``e2e/src/ctiSource.ts``) has them approve it once signed in.
12. **The promotion** by admin2 once the gate allows it.

The waits only read the gate (at most ``--wait`` seconds per definition); a gate that
refuses for a failed check is reported with its code, nothing is waived or made up.

**The bank's lint rules** (AN-071, AN-074, AN-098): the gates of ``--optional`` lint with
the ``lint`` version in PROD, which this process loads once with the configuration
runtime's own loader and binds as the API binds it for a request
(``vibesoar_api.content_lint_bank.process.prod_lint``; the load is reported in
``config_loads`` as ``api:demo-connectors:<pid>``). Never the shipped baseline in its place
(ADR 0017 G16): without a loadable version the gate refuses ``lint_config_unavailable`` at
once (it is no evidence the worker still gathers), and the run says which step brings it.

Idempotent: a repository that has the commit is not committed again, activated
definitions are left as they are, a second sync registers nothing, and a version in TEST
or PROD is not deployed again.
"""

import argparse
import asyncio
import os
import shlex
import subprocess
import sys
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import httpx
from sqlalchemy import Connection, event, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session, SessionTransaction

from vibesoar_api.authz import apply_row_security
from vibesoar_api.config_runtime.core.state import Snapshot
from vibesoar_api.connector_content import activation, files, lifecycle, reading
from vibesoar_api.connector_content.settings import ConnectorContentSettings, open_content
from vibesoar_api.content_lint_bank.process import prod_lint, why_unbound
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_connector_sdk import DevFileSecretsProvider, SecretNotFoundError
from vibesoar_connectors_mock.remote.wire import ADMIN_SECRETS_FILE, ADMIN_TOKEN_REF
from vibesoar_contracts.config import RestorePrevious
from vibesoar_contracts.connector_content import (
    CODE_CONNECTORS,
    OPTIONAL_CONNECTORS,
    ConnectorDefinitionSummary,
    ConnectorDeploy,
    ConnectorGateCheckName,
    ConnectorOwnerApprove,
    ConnectorPromote,
    ConnectorPromotionGate,
    ConnectorVersion,
    ConnectorVersionQuery,
    ConnectorVersionStatus,
)
from vibesoar_contracts.enums import Classification, Role
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import APP_ROLE
from vibesoar_db.settings import DbSettings
from vibesoar_demo_stories.live.adapters import NotLocalError, require_demo_database
from vibesoar_policy.policy_set import ALWAYS_ACTIVE

ROOT: Final = Path(__file__).resolve().parents[1]
FLOWS_MARKER: Final = "knots-demo-flows"
"""The marker of ``scripts/demo_flows.py``: a repository it may replace."""
FOLDER: Final = "connectors"
AUTHOR: Final = ("Platform Admin", "admin1@privatbank.example")
AUTHOR_ID: Final = "admin1"
BASELINE_AT: Final = datetime.fromisoformat("2026-10-30T09:30:00+01:00")
BASELINE_MESSAGE: Final = "connectors: the shipped definitions, scenarios and fixtures (version 1)"
EXPECTED: Final = 17
"""The shipped definitions (ADR 0018 section 1)."""
CHANGES_DIR: Final = ROOT / "scripts" / "demo_connectors"
CHANGES_AT: Final = datetime.fromisoformat("2026-11-02T08:15:00+01:00")


@dataclass(frozen=True)
class Change:
    """One demo change of K16: a folder of ``scripts/demo_connectors/`` over version 1."""

    connector_id: str
    message: str
    justification: str


CHANGES: Final = (
    Change(
        "defender-xdr",
        "connectors: defender-xdr v2, the alerts in Graph's own shape (K16)",
        "Defender XDR is read as the Graph security API answers it: alerts by $filter with "
        "next links, mapped from the alert's own id and createdDateTime instead of the mock "
        "world's annotation. Read shadow against PROD before the promotion.",
    ),
    Change(
        "defender-endpoint",
        "connectors: endpoint.isolate v2, look the machine up by name, then isolate it (K16)",
        "endpoint.isolate as Defender for Endpoint needs it: the machine looked up by its "
        "name, isolated by its machine id, and refused when the name is not unique. An "
        "action change: the CISO office approves it as owner before the promotion.",
    ),
)
NATIVE_PRODUCTS: Final = ["defender-xdr"]

OPTIONAL_CTI: Final = ("taxii-cti", "taxii-cti-publish")
"""The optional definitions of the demo's CTI source (ADR 0030 CT1, CT6; AN-090)."""
OPTIONAL_AT: Final = datetime.fromisoformat("2026-11-03T08:00:00+01:00")
OPTIONAL_MESSAGE: Final = (
    "connectors: taxii-cti and taxii-cti-publish as they ship, the demo's CTI source "
    "(ADR 0030 CT1, CT6)"
)
OPTIONAL_JUSTIFICATION: Final = (
    "Detection reads the fictional national CERT's TAXII 2.1 collection with taxii-cti, and "
    "sightings go back with the push collection's own writer, taxii-cti-publish (ADR 0030 "
    "CT1, CT6). Version 1 of each: a first version has no PROD to shadow against."
)
OPTIONAL_OWNER_NOTE: Final = (
    "CISO office (owner team): reviewed taxii-cti-publish v1: it posts one sighting a run "
    "to the push collection, with its own writer, after a second person approved it."
)
OPTIONAL_PROMOTION: Final = (
    "Demo reset (AN-090): reviewed {cid} v{n}: its tests, checks, scenarios and approvals "
    "as the gate shows them."
)
OWNER_ID: Final = "sbrunner"
PROMOTER_ID: Final = "admin2"
PUSH_ENV: Final = "DEMO_CONTENT_PUSH"
GATE_POLL_SECONDS: Final = 10.0
OWNER_NOT_IN_TEAM: Final = "owner_not_in_team"
DEFAULT_WORLD_URL: Final = "http://127.0.0.1:8010"
LINT_WAIT_SECONDS: Final = 90.0
"""How long the ``lint`` version in PROD may take to load in this process: on the running
stack the audit writer chains the record of its activation within seconds."""
LINT_PROCESS: Final = "api:demo-connectors"
"""This process in ``config_loads`` (with its pid): it calls the API's gates in process."""
LINT_FROM_CONFIG: Final = (
    "the reset's step config (scripts/demo_config.py) brings lint version 1 to PROD"
)


class SetupError(Exception):
    """The demo setup cannot go on; the message says why (never a secret)."""


def _git(repo: Path, *args: str, when: datetime | None = None, check: bool = True) -> str:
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
        env=env,
        check=False,
    )
    if check and done.returncode != 0:
        error = done.stderr.decode(errors="replace").strip()[:300]
        raise SetupError(f"git {args[0]} failed in {repo}: {error}")
    return done.stdout.decode(errors="replace").strip() if done.returncode == 0 else ""


def shipped_files(source: Path, baseline: Path) -> dict[str, bytes]:
    """Every file of ``<source>`` by its path in the repository (``connectors/...``). The
    definition folders must be the shipped baseline byte for byte (``baseline``, the
    folder the API and the worker read), or nothing is committed. The optional definitions
    (``OPTIONAL_CONNECTORS``, the lakehouse of LY-032) are left out: a person authors them
    through the life cycle."""
    found: dict[str, bytes] = {}
    for path in sorted(source.rglob("*")):
        if path.is_symlink():
            raise SetupError(f"{path} is a symbolic link; nothing committed")
        relative = path.relative_to(source)
        if relative.parts[0] in OPTIONAL_CONNECTORS:
            continue
        if path.is_file() and "__pycache__" not in path.parts:
            found[f"{FOLDER}/{relative.as_posix()}"] = path.read_bytes()
    ids = files.baseline_ids(source)
    if sorted(ids) != sorted(files.baseline_ids(baseline)):
        raise SetupError(f"{source} does not hold the shipped definitions; nothing committed")
    for connector_id in ids:
        here = files.baseline_files(source, connector_id).content_sha256
        if here != files.baseline_files(baseline, connector_id).content_sha256:
            raise SetupError(f"{connector_id} is not the shipped baseline; nothing committed")
    if len([i for i in ids if i not in CODE_CONNECTORS]) != EXPECTED:
        raise SetupError(f"{source} holds {len(ids)} definitions, not {EXPECTED}")
    return found


def ensure_repository(target: Path) -> None:
    """The demo flows repository; a missing one is created empty with the flows marker,
    so ``demo_flows.py`` may still replace it. Anything else that is not a git repository
    is refused."""
    if (target / ".git").is_dir():
        return
    if target.exists() and any(target.iterdir()):
        raise SetupError(f"{target} exists and is not a git repository; not touching it")
    target.mkdir(parents=True, exist_ok=True)
    _git(target, "-c", "init.defaultBranch=main", "init", "-q")
    (target / ".git" / FLOWS_MARKER).write_text(
        "created by scripts/demo_connectors.py\n", encoding="utf-8"
    )


def _head_paths(repo: Path) -> list[str] | None:
    """The files under ``connectors/`` at HEAD; ``None`` without a commit."""
    if not _git(repo, "rev-parse", "--verify", "-q", "HEAD", check=False):
        return None
    listing = _git(repo, "ls-tree", "-r", "--name-only", "HEAD", "--", f"{FOLDER}/")
    return sorted(line for line in listing.splitlines() if line)


def commit_content(repo: Path, wanted: dict[str, bytes]) -> str | None:
    """The baseline commit, only when the repository has no ``connectors/`` yet. Returns
    the commit made now, or ``None`` when the repository had it. A ``connectors/`` that
    differs (a later demo change, CN-031) is left alone."""
    present = _head_paths(repo)
    if present:
        return None
    for path, data in wanted.items():
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    _git(repo, "add", "--", FOLDER)
    _git(repo, "commit", "-q", "-m", BASELINE_MESSAGE, when=BASELINE_AT)
    return _git(repo, "rev-parse", "HEAD")


def change_files(repo: Path, change: Change, source: Path = CHANGES_DIR) -> dict[str, bytes]:
    """The folder of ``change`` as it will be committed: the repository's (version 1) with
    the change's documents over it, by path in the repository."""
    folder = f"{FOLDER}/{change.connector_id}"
    present = _head_paths(repo) or []
    found = {p: (repo / p).read_bytes() for p in present if p.startswith(f"{folder}/")}
    if not found:
        raise SetupError(f"{folder}/ is not in the repository; run the baseline first")
    documents = source / change.connector_id
    for path in sorted(documents.rglob("*")):
        if path.is_symlink():
            raise SetupError(f"{path} is a symbolic link; nothing committed")
        if path.is_file() and "__pycache__" not in path.parts:
            found[f"{folder}/{path.relative_to(documents).as_posix()}"] = path.read_bytes()
    return found


def commit_change(repo: Path, change: Change, source: Path = CHANGES_DIR) -> str | None:
    """One commit by admin1 with the change, unless the folder holds it already."""
    wanted = change_files(repo, change, source)
    if all((repo / p).is_file() and (repo / p).read_bytes() == d for p, d in wanted.items()):
        return None
    for path, data in wanted.items():
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    _git(repo, "add", "--", f"{FOLDER}/{change.connector_id}")
    _git(repo, "commit", "-q", "-m", change.message, when=CHANGES_AT)
    return _git(repo, "rev-parse", "HEAD")


def optional_files(source: Path) -> dict[str, bytes]:
    """The folders of ``OPTIONAL_CTI`` as they ship, by path in the repository."""
    found: dict[str, bytes] = {}
    for connector_id in OPTIONAL_CTI:
        folder = source / connector_id
        if folder.is_symlink() or not (folder / "connector.yaml").is_file():
            raise SetupError(f"{folder} is not a shipped definition; nothing committed")
        for path in sorted(folder.rglob("*")):
            if path.is_symlink():
                raise SetupError(f"{path} is a symbolic link; nothing committed")
            if path.is_file() and "__pycache__" not in path.parts:
                found[f"{FOLDER}/{connector_id}/{path.relative_to(folder).as_posix()}"] = (
                    path.read_bytes()
                )
    return found


def commit_optional(repo: Path, wanted: dict[str, bytes]) -> str | None:
    """One commit by admin1 with the optional folders, unless the repository holds them as
    they ship already. A folder that differs (a later change of the bank's) is refused."""
    present = set(_head_paths(repo) or [])
    folders = tuple(f"{FOLDER}/{c}/" for c in OPTIONAL_CTI)
    ours = {p for p in present if p.startswith(folders)}
    if ours == set(wanted) and all((repo / p).read_bytes() == d for p, d in wanted.items()):
        return None
    if ours:
        raise SetupError("the repository holds another taxii-cti folder; nothing committed")
    for path, data in wanted.items():
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    _git(repo, "add", "--", *(f"{FOLDER}/{c}" for c in OPTIONAL_CTI))
    _git(repo, "commit", "-q", "-m", OPTIONAL_MESSAGE, when=OPTIONAL_AT)
    return _git(repo, "rev-parse", "HEAD")


def push(mode: str) -> str:
    """``DEMO_CONTENT_PUSH`` with ``KNOTS_CONTENT_FETCH=<mode>``, as in
    ``scripts/demo_capabilities.py``: the repository's ``main`` into the stack's content
    repository. Unset: nothing to push."""
    command = os.environ.get(PUSH_ENV, "").strip()
    if not command:
        return "not pushed (DEMO_CONTENT_PUSH is not set)"
    done = subprocess.run(  # noqa: S603 - the reset's own command line, no shell
        shlex.split(command),
        env={**os.environ, "KNOTS_CONTENT_FETCH": mode},
        capture_output=True,
        check=False,
    )
    if done.returncode != 0:
        error = done.stderr.decode(errors="replace").strip().splitlines()[-3:]
        raise SetupError(f"the push into the content repository failed: {' / '.join(error)}")
    return f"pushed into the stack's content repository ({mode})"


def baseline_commit(repo: Path) -> str:
    """The commit that brought ``connectors/`` (the first one touching it)."""
    found = _git(repo, "log", "--reverse", "--format=%H", "--", f"{FOLDER}/")
    if not found:
        raise SetupError("the repository has no commit with connectors/")
    return found.splitlines()[0]


async def native_world(url: str, secrets_file: Path) -> list[str]:
    """PROD's Defender XDR in its native shape (``POST /_world/prod/native``); the
    tenant's native products. The admin token never leaves the request."""
    provider = DevFileSecretsProvider(secrets_file)
    try:
        token = (await provider.get(ADMIN_TOKEN_REF)).get_secret_value()
    except SecretNotFoundError:
        raise SetupError(f"no mock world admin token in {secrets_file}") from None
    except (OSError, ValueError):
        raise SetupError(f"{secrets_file} cannot be read") from None
    try:
        async with httpx.AsyncClient(base_url=url.rstrip("/"), timeout=10) as client:
            response = await client.post(
                "/_world/prod/native",
                json={"products": NATIVE_PRODUCTS},
                headers={"Authorization": f"Bearer {token}"},
            )
    except httpx.HTTPError as error:
        raise SetupError(f"the mock world is not reachable ({type(error).__name__})") from None
    if response.status_code != 200:
        raise SetupError(f"the mock world answered HTTP {response.status_code}")
    found = response.json().get("native")
    return [str(p) for p in found] if isinstance(found, list) else []


def database_url() -> str:
    """``VIBESOAR_DATABASE_URL``: a local demo database only (LR-9), as for the flows."""
    url = DbSettings().database_url.get_secret_value()
    try:
        require_demo_database(url)
    except NotLocalError as error:
        raise SetupError(f"{error}; the demo setup is for local demo databases only") from None
    return url


class AppRoleSession(Session):
    """Every transaction works as ``app_rw``, like the API."""


@event.listens_for(AppRoleSession, "after_begin")
def _app_role(session: Session, transaction: SessionTransaction, connection: Connection) -> None:
    connection.execute(text(f"SET LOCAL ROLE {APP_ROLE}"))


async def principal_of(
    sessions: async_sessionmaker[AsyncSession], user_id: str, role: Role
) -> Principal:
    """The seeded user as a request would see them: the always-active roles they are
    eligible for plus ``role``, which must be one of their eligible roles."""
    async with sessions() as session, session.begin():
        user = await session.scalar(select(db.User).where(db.User.id == user_id))
    eligible = (
        frozenset(Role(r) for r in user.roles if r in Role.__members__.values())
        if user is not None and user.active
        else frozenset()
    )
    if role not in eligible:
        raise SetupError(
            f"{user_id} is not an active {role.value}; seed the demo first (vs-db seed demo)"
        )
    return Principal(
        user_id=user_id,
        display_name=user.display_name if user is not None else user_id,
        roles=(eligible & ALWAYS_ACTIVE) | {role},
        group_ids=frozenset(user.group_ids or ()) if user is not None else frozenset(),
        session_id="demo-setup",
        max_classification=Classification.INTERNAL,
    )


@dataclass
class Setup:
    sessions: async_sessionmaker[AsyncSession]
    flows: FlowApiSettings
    settings: ConnectorContentSettings
    author: Principal

    async def as_user[T](
        self, principal: Principal, step: Callable[[AsyncSession], Awaitable[T]]
    ) -> T:
        """One transaction as ``principal``, row level security applied as for a request."""
        async with self.sessions() as session, session.begin():
            await apply_row_security(session, principal)
            return await step(session)

    async def baseline(self) -> list[str]:
        """Version 1 in PROD for every shipped definition without an activation, as the
        API's first start would do; the connectors activated now."""
        async with self.sessions() as session, session.begin():
            return await activation.ensure_baseline(
                session, datetime.now(UTC), self.settings.baseline_dir
            )

    async def sync(self) -> list[str]:
        repository = open_content(self.flows)
        result = await self.as_user(
            self.author,
            lambda s: lifecycle.sync(
                s, self.author, repository, self.flows, self.settings, datetime.now(UTC)
            ),
        )
        return [f"{r.connector_id} v{r.version} {r.status.value}" for r in result.registered]

    async def deploy(self, change: Change) -> str:
        """Version 2 of ``change`` in TEST as admin1 with its justification; what happened."""
        page = await self.as_user(
            self.author,
            lambda s: reading.list_versions(
                s, self.author, change.connector_id, ConnectorVersionQuery(limit=10)
            ),
        )
        newest = page.items[0] if page.items else None
        if newest is None or newest.version < 2:
            raise SetupError(f"{change.connector_id} has no version 2; the sync registered none")
        if newest.status in (ConnectorVersionStatus.IN_TEST, ConnectorVersionStatus.IN_PROD):
            return f"{change.connector_id} v{newest.version} {newest.status.value} already"
        if newest.status is not ConnectorVersionStatus.VALIDATED or newest.commit_sha is None:
            raise SetupError(f"{change.connector_id} v{newest.version} is {newest.status.value}")
        body = ConnectorDeploy(
            commit_sha=newest.commit_sha,
            content_sha256=newest.content_sha256,
            justification=change.justification,
            note="Demo change of K16 (CN-031).",
        )
        repository = open_content(self.flows)
        done = await self.as_user(
            self.author,
            lambda s: lifecycle.deploy(
                s,
                self.author,
                self.settings,
                change.connector_id,
                newest.version,
                body,
                repository,
                datetime.now(UTC),
            ),
        )
        return f"{change.connector_id} v{done.version} {done.status.value}"

    async def newest(self, connector_id: str) -> ConnectorVersion | None:
        page = await self.as_user(
            self.author,
            lambda s: reading.list_versions(
                s, self.author, connector_id, ConnectorVersionQuery(limit=10)
            ),
        )
        return page.items[0] if page.items else None

    async def deploy_first(self, version: ConnectorVersion) -> None:
        """A validated version 1 of an optional definition in TEST as admin1."""
        if version.commit_sha is None:
            raise SetupError(f"{version.connector_id} v{version.version} has no commit")
        body = ConnectorDeploy(
            commit_sha=version.commit_sha,
            content_sha256=version.content_sha256,
            justification=OPTIONAL_JUSTIFICATION,
            note="The demo's CTI source (AN-090).",
        )
        repository = open_content(self.flows)
        await self.as_user(
            self.author,
            lambda s: lifecycle.deploy(
                s,
                self.author,
                self.settings,
                version.connector_id,
                version.version,
                body,
                repository,
                datetime.now(UTC),
            ),
        )

    async def gate(self, version: ConnectorVersion, promoter: Principal) -> ConnectorPromotionGate:
        repository = open_content(self.flows)
        return await self.as_user(
            promoter,
            lambda s: lifecycle.promotion_gate(
                s,
                promoter,
                self.settings,
                version.connector_id,
                version.version,
                repository,
                datetime.now(UTC),
            ),
        )

    async def approve(self, version: ConnectorVersion, owner: Principal) -> None:
        if version.compiled_sha256 is None:
            raise SetupError(f"{version.connector_id} v{version.version} did not compile")
        body = ConnectorOwnerApprove(
            content_sha256=version.content_sha256,
            compiled_sha256=version.compiled_sha256,
            script_hashes=list(version.script_hashes),
            note=OPTIONAL_OWNER_NOTE,
        )
        await self.as_user(
            owner,
            lambda s: lifecycle.approve_owner(
                s,
                owner,
                self.settings,
                version.connector_id,
                version.version,
                body,
                datetime.now(UTC),
            ),
        )

    async def promote(self, version: ConnectorVersion, promoter: Principal) -> None:
        if version.commit_sha is None or version.compiled_sha256 is None:
            raise SetupError(f"{version.connector_id} v{version.version} has no gate")
        body = ConnectorPromote(
            commit_sha=version.commit_sha,
            content_sha256=version.content_sha256,
            compiled_sha256=version.compiled_sha256,
            script_hashes=list(version.script_hashes),
            reviewed_shadow_run_ids=[],
            justification=OPTIONAL_PROMOTION.format(cid=version.connector_id, n=version.version),
            restore_previous=RestorePrevious.ALLOWED,
            note="The demo's CTI source (AN-090).",
        )
        repository = open_content(self.flows)
        await self.as_user(
            promoter,
            lambda s: lifecycle.promote(
                s,
                promoter,
                self.settings,
                version.connector_id,
                version.version,
                body,
                repository,
                datetime.now(UTC),
            ),
        )

    async def definitions(self) -> list[ConnectorDefinitionSummary]:
        return await self.as_user(
            self.author,
            lambda s: reading.list_definitions(s, self.author, datetime.now(UTC)),
        )


def problems_of(found: Sequence[ConnectorDefinitionSummary]) -> list[str]:
    """What is not as the demo needs it: every definition in PROD at version 1."""
    problems = [
        f"{d.connector_id}: PROD is "
        + ("missing" if d.prod is None else f"v{d.prod.version} {d.prod.status.value}")
        for d in found
        if d.prod is None or d.prod.version != 1 or d.prod.status.value != "in_prod"
    ]
    if len(found) != EXPECTED:
        problems.append(f"{len(found)} definitions, not {EXPECTED}")
    return problems


async def run_changes(url: str, repository: Path, settings: ConnectorContentSettings) -> int:
    """Steps 6 and 7 of ``--changes``: sync as admin1, both versions 2 in TEST."""
    engine = async_engine(url)
    try:
        sessions = async_sessionmaker(
            engine, expire_on_commit=False, sync_session_class=AppRoleSession
        )
        setup = Setup(
            sessions=sessions,
            flows=FlowApiSettings(repository=repository),
            settings=settings,
            author=await principal_of(sessions, AUTHOR_ID, Role.PLATFORM_ADMIN),
        )
        registered = await setup.sync()
        sys.stdout.write(
            f"Synced as admin1: {', '.join(registered) if registered else 'nothing new'}\n"
        )
        for change in CHANGES:
            sys.stdout.write(f"In TEST as admin1: {await setup.deploy(change)}\n")
    finally:
        await engine.dispose()
    sys.stdout.write(
        "Next, in the demo (e2e/operators/connectors.op.ts): admin2 reviews the read shadow "
        "of defender-xdr v2 (only 'same') and promotes it; sbrunner approves endpoint.isolate "
        "v2 as the owner team; admin2 promotes it.\n"
    )
    return 0


def lint_line(snapshot: Snapshot) -> str:
    """What this process lints with, or why every promotion gate refuses
    ``lint_config_unavailable`` and which step brings the rules."""
    if snapshot.loaded is not None:
        return f"The bank's lint rules: {snapshot.loaded.label} in PROD, loaded and bound"
    return (
        f"lint: {why_unbound(snapshot)}; every promotion gate refuses lint_config_unavailable; "
        f"{LINT_FROM_CONFIG}"
    )


def _reason(error: ApiError) -> str:
    reason = error.details.get("reason")
    return f"{error.status} {reason}" if reason else f"{error.status} {error.message}"


WAITING_SUFFIX: Final = "_missing"
"""A gate refusal of evidence the worker has not recorded yet (``replay_missing``,
``scenarios_missing``, ...): waited for. ``owner_approval_missing`` is given instead."""


async def release_optional(
    setup: Setup, connector_id: str, owner: Principal, promoter: Principal, wait: float
) -> str:
    """Version 1 of one optional definition through its life cycle (steps 10 to 12);
    what happened, or raises ``SetupError`` with the gate's codes."""
    version = await setup.newest(connector_id)
    if version is None:
        raise SetupError(f"{connector_id}: the sync registered no version")
    if version.status in (ConnectorVersionStatus.IN_PROD, ConnectorVersionStatus.DEGRADED):
        return f"{connector_id} v{version.version} {version.status.value} already"
    if version.status is ConnectorVersionStatus.VALIDATED:
        await setup.deploy_first(version)
        sys.stdout.write(f"In TEST as admin1: {connector_id} v{version.version}\n")
    elif version.status is not ConnectorVersionStatus.IN_TEST:
        raise SetupError(f"{connector_id} v{version.version} is {version.status.value}")
    deadline = time.monotonic() + wait
    approved = False
    while True:
        found = await setup.newest(connector_id)
        if found is not None and found.version == version.version:
            version = found
        gate = await setup.gate(version, promoter)
        open_checks = [c for c in gate.checks if not c.passed and not c.waived]
        if not open_checks:
            break
        names = {c.name for c in open_checks}
        if ConnectorGateCheckName.OWNER_APPROVAL in names and not approved:
            approved = True
            try:
                await setup.approve(version, owner)
            except ApiError as error:
                if error.details.get("reason") == OWNER_NOT_IN_TEAM:
                    return (
                        f"{connector_id} v{version.version} in TEST, waiting for the owner "
                        f"approval of {owner.user_id}, who has not signed in yet (demo-play "
                        "asks for it)"
                    )
                raise SetupError(
                    f"{connector_id} v{version.version}: owner approval refused ({_reason(error)})"
                ) from None
            sys.stdout.write(f"Approved by {owner.user_id} (owner team): {connector_id}\n")
            continue
        codes = ", ".join(
            f"{c.name.value}:{c.refusal.value if c.refusal else '?'}" for c in open_checks
        )
        waiting = all(
            c.refusal is not None
            and c.refusal.value.endswith(WAITING_SUFFIX)
            and c.name is not ConnectorGateCheckName.OWNER_APPROVAL
            for c in open_checks
        )
        if not waiting or time.monotonic() > deadline:
            raise SetupError(f"{connector_id} v{version.version}: gate {codes}")
        await asyncio.sleep(GATE_POLL_SECONDS)
    try:
        await setup.promote(version, promoter)
    except ApiError as error:
        raise SetupError(
            f"{connector_id} v{version.version}: promotion refused ({_reason(error)})"
        ) from None
    return f"{connector_id} v{version.version} promoted to PROD by {promoter.user_id}"


async def run_optional(
    url: str, repository: Path, settings: ConnectorContentSettings, wait: float
) -> int:
    """Steps 9 to 12 of ``--optional``: sync, then each definition through its gate."""
    engine = async_engine(url)
    try:
        sessions = async_sessionmaker(
            engine, expire_on_commit=False, sync_session_class=AppRoleSession
        )
        setup = Setup(
            sessions=sessions,
            flows=FlowApiSettings(repository=repository),
            settings=settings,
            author=await principal_of(sessions, AUTHOR_ID, Role.PLATFORM_ADMIN),
        )
        owner = await principal_of(sessions, OWNER_ID, Role.APPROVER)
        promoter = await principal_of(sessions, PROMOTER_ID, Role.PLATFORM_ADMIN)
        async with prod_lint(
            sessions,
            repository=str(repository),
            instance=f"{LINT_PROCESS}:{os.getpid()}",
            wait_seconds=LINT_WAIT_SECONDS,
        ) as snapshot:
            line = lint_line(snapshot)
            (sys.stdout if snapshot.loaded is not None else sys.stderr).write(f"{line}\n")
            registered = await setup.sync()
            sys.stdout.write(
                f"Synced as admin1: {', '.join(registered) if registered else 'nothing new'}\n"
            )
            for connector_id in OPTIONAL_CTI:
                done = await release_optional(setup, connector_id, owner, promoter, wait)
                sys.stdout.write(f"{done}\n")
    finally:
        await engine.dispose()
    return 0


def optional(url: str, repository: Path, settings: ConnectorContentSettings, wait: float) -> int:
    made = commit_optional(repository, optional_files(ROOT / FOLDER))
    sys.stdout.write(
        f"Committed taxii-cti and taxii-cti-publish as admin1: {made[:10]}\n"
        if made is not None
        else "taxii-cti and taxii-cti-publish are in the repository already\n"
    )
    sys.stdout.write(f"{push('fast-forward')}\n")
    return asyncio.run(run_optional(url, repository, settings, wait))


async def run(url: str, repository: Path, settings: ConnectorContentSettings) -> int:
    engine = async_engine(url)
    try:
        sessions = async_sessionmaker(
            engine, expire_on_commit=False, sync_session_class=AppRoleSession
        )
        setup = Setup(
            sessions=sessions,
            flows=FlowApiSettings(repository=repository),
            settings=settings,
            author=await principal_of(sessions, AUTHOR_ID, Role.PLATFORM_ADMIN),
        )
        activated = await setup.baseline()
        sys.stdout.write(
            f"Version 1 in PROD: {len(activated)} shipped definition(s) activated (KNOTS)\n"
            if activated
            else "Version 1 in PROD: already active\n"
        )
        registered = await setup.sync()
        sys.stdout.write(
            f"Synced as admin1: {', '.join(registered) if registered else 'nothing new'}\n"
        )
        found = await setup.definitions()
    finally:
        await engine.dispose()
    for summary in found:
        prod = (
            "-" if summary.prod is None else f"v{summary.prod.version} {summary.prod.status.value}"
        )
        sys.stdout.write(f"  {summary.connector_id:<20} PROD {prod}\n")
    problems = problems_of(found)
    for problem in problems:
        sys.stderr.write(f"demo_connectors: {problem}\n")
    return 1 if problems else 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scripts/demo_connectors.py", description=(__doc__ or "").splitlines()[0]
    )
    parser.add_argument("--repository", type=Path, default=ROOT / "var" / "flows-repo")
    parser.add_argument("--source", type=Path, default=ROOT / FOLDER)
    parser.add_argument(
        "--changes",
        action="store_true",
        help="also the demo changes of K16 (CN-031): both versions 2 in TEST",
    )
    parser.add_argument(
        "--no-world", action="store_true", help="with --changes: leave the mock world as it is"
    )
    parser.add_argument(
        "--optional",
        action="store_true",
        help="only the demo's CTI source on the running stack: taxii-cti and "
        "taxii-cti-publish through their life cycle to PROD (AN-090)",
    )
    parser.add_argument(
        "--wait",
        type=float,
        default=900.0,
        help="with --optional: seconds to wait per definition for the worker's checks",
    )
    args = parser.parse_args(argv)
    repository = Path(args.repository).resolve()
    settings = ConnectorContentSettings()
    try:
        url = database_url()
        if args.optional:
            ensure_repository(repository)
            return optional(url, repository, settings, args.wait)
        wanted = shipped_files(Path(args.source).resolve(), settings.baseline_dir)
        ensure_repository(repository)
        made = commit_content(repository, wanted)
        if made is not None:
            sys.stdout.write(f"Committed connectors/ as admin1: {made[:10]}\n")
        else:
            first = baseline_commit(repository)
            sys.stdout.write(f"connectors/ is in the repository already: {first[:10]}\n")
        code = asyncio.run(run(url, repository, settings))
        if code == 0 and args.changes:
            code = changes(url, repository, settings, world=not args.no_world)
    except SetupError as error:
        sys.stderr.write(f"demo_connectors: {error}\n")
        return 2
    return code


def changes(url: str, repository: Path, settings: ConnectorContentSettings, *, world: bool) -> int:
    if world:
        world_url = os.environ.get("VIBESOAR_MOCK_WORLD_URL") or DEFAULT_WORLD_URL
        secrets_file = Path(
            os.environ.get("VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE") or ROOT / ADMIN_SECRETS_FILE
        )
        native = asyncio.run(native_world(world_url, secrets_file))
        sys.stdout.write(f"Mock world PROD native: {', '.join(native) or 'none'}\n")
    for change in CHANGES:
        made = commit_change(repository, change)
        sys.stdout.write(
            f"Committed {change.connector_id} v2 as admin1: {made[:10]}\n"
            if made is not None
            else f"{change.connector_id} v2 is in the repository already\n"
        )
    return asyncio.run(run_changes(url, repository, settings))


if __name__ == "__main__":
    sys.exit(main())
