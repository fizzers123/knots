"""Demo setup of the capabilities (NB-060, ADR 0021 section 9 step 5): ``capabilities/`` in
the content repository, every notebook in PROD and the capability switches to ``gold``.

    uv run python scripts/demo_capabilities.py [--repository var/flows-repo] [--source capabilities]
    uv run python scripts/demo_capabilities.py --prod      # on the running stack, canaries on
    uv run python scripts/demo_capabilities.py --changes [--no-world]

Local development only (``make demo-capabilities``; ``scripts/demo_reset.sh`` runs the first
form as the step ``capabilities`` before the stack starts and ``--prod`` in its step
``finish``, once the worker runs with canaries on). It refuses a database that libpq would
not reach on 127.0.0.1, localhost or ::1 and one without the demo marker of the reset
(LR-9), as the other demo scripts do.

**The first form** (before the stack starts, as the flows and connectors steps did):

1. **Repository.** On a database that knows no notebook commit yet, a fresh demo content
   repository at ``--repository`` (one this script or ``demo_flows.py`` made is replaced,
   anything else is refused) with one commit by ``admin1 <admin1@privatbank.example>`` at a
   fixed date: ``capabilities/`` as it ships, byte for byte (``--source`` must hold exactly
   the shipped folder, ``VIBESOAR_NOTEBOOKS_BASELINE_DIR``). The same files always give the
   same commit SHA. A database that knows a notebook commit keeps its repository.
2. **The baseline activation**, explicit as before: the shipped request notebooks (Bronze
   intake, Bronze requests, Act) become version 1 in PROD, activated by KNOTS
   (``vibesoar_api.notebooks.baseline.ensure_baseline``, NB-020's byte-exact proof stands
   for it), then the shipped connector definitions their health, describe and fallback
   (``vibesoar_api.connector_content.activation.ensure_baseline``), then version 1 of every
   configuration domain without an activation (``vibesoar_api.config.activation.
   ensure_baseline``, as the step ``config`` does after it), so ``lint`` is in PROD before
   the first gated promotion. No audit writer runs before the stack starts, and a process
   loads a configuration version only once the record of its activation is chained
   (CF-T7): the pending outbox events are chained here, as ``vs-config activate`` does.
   The API's start hooks do the same and find all of them active.
3. **Sync** as admin1: the commit registers every notebook of a flow kind (Silver, Gold,
   Decide, Enrich); the request notebooks are the baseline's content and register nothing.
4. **The notebooks the live demo runs on** (the moved normalise flows, the Decide and the
   Enrich notebooks): their test in the flow sandbox, deploy to TEST by admin1 with a
   justification, the TEST pipeline and their scenarios (each in a confined child with a
   scratch database), all as the worker's own jobs (``vibesoar_worker.notebooks.jobs``);
   promoted to PROD by admin2 through the gate; enabled by admin1. Before the stack starts,
   so the live stories meet them from the first poll, as with the flows before.

**The homelab's CTI source** (AN-039, the first form only, and only with
``KNOTS_CTI_TAXII_URL``, ``KNOTS_CTI_READ_COLLECTION`` and ``KNOTS_CTI_INSTANCE_ID`` in the
environment, which ``make homelab-reset`` reads from its env file): after the baseline
commit, one commit by admin1 lays the root-relative version of AN-038
(``content-versions/detection-taxii-cti-any-root/``, its README excepted) over
``capabilities/detection/``. After the live flows, both of its Bronze notebooks
(``bronze-taxii-cti``, ``bronze-taxii-cti-requests``) run the life cycle of a request
notebook: the worker's test job in process (unit tests, replay and the TEST pipeline at the
mock world's OpenCTI-like tenant), deploy to TEST by admin1 with the justification, the
generated checks and author scenarios in process, the owner approval by ``sbrunner`` where
the gate asks for it, and the promotion by admin2 once the gate allows it. A gate that
waits for evidence only the running worker produces (the read shadow against PROD) is
reported with its check and reason code; nothing is waived or made up. Unset: nothing of
this runs, and the commits and versions are the ones above.

**``--prod``** (the reset's ``finish``, the stack running with canaries on, so every
promotion below gets its promotion canary):

5. Every **Silver record notebook**: admin1 deploys it to TEST, the worker runs its TEST
   pipeline and scenarios, admin2 promotes it once the gate passes, admin1 enables its flow
   with a reason (the Silver runtime reads enabled flows only).
6. Every **Gold notebook** goes to TEST (admin1). For detection, identity, ueba,
   firewall_policy and ticketing: once every source its consumers degrade on has had its
   first successful scheduled read (``VIBESOAR_SILVER_SCHEDULE_SHADOW``, NB-041), admin1
   asks for the equivalence run of the candidate; it must pass with at least one output
   compared and none differing (a run that fails is asked again, every minute, a few
   times: the reads may still be filling). admin2 promotes it naming the run; admin1 asks
   for the equivalence run of the PROD version (the switch's evidence), admin2 switches
   the capability to ``gold`` naming it. **Sandbox stays ``legacy``**: it has no Gold
   consumer until NB-092, so its Gold stays in TEST.

No run, read, approval or canary is made up: the worker runs every check, every gate is
the API's, and the waits only read. No shipped schedule changes.

**``--changes``** (after the reset, on the running stack): NB-051's two versions of
``scripts/demo_capabilities/detection/`` laid over ``capabilities/detection/``, one commit
by admin1 per change:

7. The mock world's PROD gets Defender XDR in its native shape (``POST
   /_world/prod/native``; ``--no-world`` skips it), so version 2's read shadow compares
   against native PROD.
8. ``detection/bronze-defender-xdr`` v2 (Graph's own shape): committed, synced, deployed
   by admin1 once its tests passed, promoted by admin2 once its read shadow has its
   reviewed ticks, all ``same``.
9. ``detection/act-defender-endpoint-endpoint-isolate`` v2 (look up, then isolate):
   committed, synced, deployed by admin1, approved by ``sbrunner`` as the owner team
   (CISO office) where the gate asks for it, promoted by admin2. Team membership comes
   from the IdP only: ``sbrunner`` must have signed in once (KNOTS keeps the groups of the
   last sign-in), else the approval is reported missing and nothing is granted here.

**The content repository of the stack.** The API and the worker read the content
repository from its own volume (NB-076, ADR 0022 E3), never from ``var/flows-repo``. After
every commit this script runs ``DEMO_CONTENT_PUSH`` (a command line, run without a shell;
``scripts/demo_reset.sh`` and ``make demo-capabilities`` set it to the compose service
``content-repo``), which fetches the repository's ``main`` into the volume: with
``KNOTS_CONTENT_FETCH=reset`` after the reset's commit (a new world), ``fast-forward`` for
``--changes`` (refused when the content branch moved meanwhile, for example by a draft).
Unset (``make dev``, whose processes read ``var/flows-repo`` themselves), nothing is pushed.

Every step goes through the service layer of the API with an explicit principal built
from the seeded user, as a request would; the policy and the database triggers check each
step. Reports name ids, versions, hashes, statuses and reason codes only.

**The bank's lint rules** (AN-071, AN-074, AN-098). Every promotion gate lints with the
``lint`` version in PROD. The API binds it per request; this process loads it once per run
with the configuration runtime's own loader and binds it the same way
(``vibesoar_api.content_lint_bank.process.prod_lint``: the activation's audit record, the
hash, the guardrails and the suite checked here, the load reported in ``config_loads`` as
``api:demo-capabilities:<pid>``). Never the shipped baseline in its place (ADR 0017 G16):
without a loadable version every gate refuses ``lint_config_unavailable``, the run says
which step brings it, and no wait is spent on that refusal.

Idempotent: a repository with the commit is not committed again, activated notebooks and
definitions are left as they are, a second sync registers nothing, a version in TEST or
PROD is not deployed again, a capability on ``gold`` is not switched again.
"""

import argparse
import asyncio
import os
import shlex
import shutil
import subprocess
import sys
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import httpx
from knots.repository import LocalGitRepository
from sqlalchemy import Connection, event, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session, SessionTransaction

from vibesoar_api.authz import apply_row_security
from vibesoar_api.config import activation as config_activation
from vibesoar_api.config_runtime.core.state import Snapshot
from vibesoar_api.connector_content import activation as connector_activation
from vibesoar_api.connector_content.settings import ConnectorContentSettings, open_content
from vibesoar_api.content_lint_bank.process import prod_lint, why_unbound
from vibesoar_api.flows import service as flow_service
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.notebooks import baseline, lifecycle, reading, rules, switch, sync, tiers
from vibesoar_api.notebooks.settings import NotebookSettings
from vibesoar_api.notebooks.storage import flow_row
from vibesoar_audit.settings import AuditSettings
from vibesoar_audit.writer import append_all
from vibesoar_connector_sdk import DevFileSecretsProvider, SecretNotFoundError
from vibesoar_connector_sdk.content.layout import repository_tier_moves
from vibesoar_connectors_mock.remote.wire import ADMIN_SECRETS_FILE, ADMIN_TOKEN_REF
from vibesoar_contracts.config import RestorePrevious
from vibesoar_contracts.connector_content import ConnectorRunStatus
from vibesoar_contracts.content_tests import ScenarioRunStatus
from vibesoar_contracts.enums import Capability, Classification, Role
from vibesoar_contracts.flows import FlowEnvironment, FlowToggle
from vibesoar_contracts.notebooks import (
    REQUEST_KINDS,
    CapabilitySwitch,
    CapabilitySwitchMode,
    EquivalenceRunStatus,
    GoldEquivalenceRun,
    GoldEquivalenceRunCreate,
    Notebook,
    NotebookDeploy,
    NotebookGateCheckName,
    NotebookGateRefusal,
    NotebookKind,
    NotebookOwnerApprove,
    NotebookPromote,
    NotebookPromotionGate,
    NotebookVersion,
    NotebookVersionStatus,
    kind_of_stem,
)
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import APP_ROLE, SystemScopedSession
from vibesoar_db.scheduled_reads import READ_SUCCEEDED
from vibesoar_db.settings import DbSettings
from vibesoar_demo_stories.live.adapters import NotLocalError, require_demo_database
from vibesoar_policy.policy_set import ALWAYS_ACTIVE
from vibesoar_worker.notebooks.jobs import (
    JobContext,
    execute_scenario_runs,
    execute_test_runs,
    run_flow_test_pipeline,
    unit_test_flow_version,
)
from vibesoar_worker.silver_records.catalog import is_record_source

ROOT: Final = Path(__file__).resolve().parents[1]
FOLDER: Final = "capabilities"
MARKER: Final = "knots-demo-flows"
"""The marker of the demo content repository (``demo_flows.py``'s name): a repository this
script may replace."""
AUTHOR: Final = ("Platform Admin", "admin1@privatbank.example")
AUTHOR_ID: Final = "admin1"
PROMOTER_ID: Final = "admin2"
OWNER_ID: Final = "sbrunner"
"""The CISO office's approver: the owner team of action changes (ADR 0018 K5)."""
BASELINE_AT: Final = datetime.fromisoformat("2026-10-30T09:30:00+01:00")
BASELINE_MESSAGE: Final = (
    "capabilities: the shipped notebooks, tests, scenarios and fixtures (version 1)"
)
CHANGES_AT: Final = datetime.fromisoformat("2026-11-02T08:15:00+01:00")
CHANGES_DIR: Final = ROOT / "scripts" / "demo_capabilities"
SKIPPED_PARTS: Final = frozenset({"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"})
NOTE: Final = "Demo setup (make demo-capabilities)."
PUSH_ENV: Final = "DEMO_CONTENT_PUSH"
DEFAULT_WORLD_URL: Final = "http://127.0.0.1:8010"
NATIVE_PRODUCTS: Final = ["defender-xdr"]

GOLD_STEM: Final = "gold"
SWITCHED: Final = (
    Capability.DETECTION,
    Capability.IDENTITY,
    Capability.UEBA,
    Capability.FIREWALL_POLICY,
    Capability.TICKETING,
)
"""The capabilities switched to ``gold``; sandbox has no Gold consumer until NB-092."""
CONSUMER_SOURCES: Final[dict[Capability, tuple[str, ...]]] = {
    Capability.DETECTION: ("defender-endpoint",),
    Capability.IDENTITY: ("active-directory", "entra-id"),
    Capability.UEBA: ("entra-id", "defender-endpoint"),
    Capability.FIREWALL_POLICY: ("fortigate",),
    Capability.TICKETING: ("servicenow-cmdb", "tenable"),
}
"""The sources whose scheduled read a capability's Gold consumers degrade on (NB-041 to
NB-043, NB-092): each needs its first successful read before the candidate is compared.
Tenable's (every 21600 s, its first one within five minutes of a start) is the
vulnerabilities section's (``enrichment-vulnerabilities``)."""
EQUIVALENCE_TRIES: Final = 10
WAIT_SECONDS: Final = 10.0
WAIT_LIMIT: Final = 45 * 60.0
"""How long ``--prod`` and ``--changes`` wait for the worker in all (the TEST pipelines,
the scenarios, the scheduled reads, the equivalence runs, the read shadow)."""
LINT_WAIT_SECONDS: Final = 90.0
"""How long the ``lint`` version in PROD may take to load in this process: on the running
stack the audit writer chains the record of its activation within seconds."""
LINT_PROCESS: Final = "api:demo-capabilities"
"""This process in ``config_loads`` (with its pid): it calls the API's gates in process."""
LINT_FROM_THIS_STEP: Final = (
    "this step activates version 1 of every configuration domain before its first promotion"
)
LINT_FROM_CONFIG: Final = (
    "the reset's step config (scripts/demo_config.py) brings lint version 1 to PROD"
)
REFUSED_FOR_GOOD: Final = ("_failed", "_invalid", "_differs", "_different")
"""Gate refusals of a check that ran and failed: waiting changes nothing."""
BANK_RULES_MISSING: Final = NotebookGateRefusal.LINT_CONFIG_UNAVAILABLE
"""The bank's lint rules are not bound in this process. It loads them once, before its
promotions, so waiting changes nothing either: refused at once, it never uses up the wait
that the worker's own checks still need (the Gold gates on knots-test, AN-098)."""


@dataclass(frozen=True)
class Change:
    """One demo change of NB-051: files of ``scripts/demo_capabilities/detection/``."""

    stem: str
    files: tuple[str, ...]
    message: str
    justification: str


CHANGES: Final = (
    Change(
        "bronze-defender-xdr",
        (
            "bronze/bronze-defender-xdr.ipynb",
            "tests/test_bronze_defender_xdr.py",
            "fixtures/defender-xdr/alerts_v2.json",
            "scenarios/bronze-defender-xdr/alert-sent-again-is-read-once.yaml",
        ),
        "capabilities: detection/bronze-defender-xdr v2, the alerts in Graph's own shape (K16)",
        "Defender XDR is read as the Graph security API answers it: alerts by $filter with "
        "next links, mapped from the alert's own id and createdDateTime instead of the mock "
        "world's annotation. Read shadow against PROD before the promotion.",
    ),
    Change(
        "act-defender-endpoint-endpoint-isolate",
        (
            "act/act-defender-endpoint-endpoint-isolate.ipynb",
            "tests/test_act_defender_endpoint_endpoint_isolate.py",
            "fixtures/defender-endpoint/machines_by_name.json",
            "fixtures/defender-endpoint/machines_by_name_none.json",
            "fixtures/defender-endpoint/machines_by_name_two.json",
            "fixtures/defender-endpoint/machine_isolate.json",
            "scenarios/act-defender-endpoint-endpoint-isolate/isolate-by-name.yaml",
            "scenarios/act-defender-endpoint-endpoint-isolate/reimaged-name-refused.yaml",
        ),
        "capabilities: detection/act-defender-endpoint-endpoint-isolate v2, look the machine "
        "up by name, then isolate it (K16)",
        "endpoint.isolate as Defender for Endpoint needs it: the machine looked up by its "
        "name, isolated by its machine id, and refused when the name is not unique. An "
        "action change: the CISO office approves it as owner before the promotion.",
    ),
)


CTI_ENV: Final = ("KNOTS_CTI_TAXII_URL", "KNOTS_CTI_READ_COLLECTION", "KNOTS_CTI_INSTANCE_ID")
"""The homelab's CTI source (AN-039): ``scripts/demo_config.py`` reads the values; this
script only whether they are set."""
CTI_VERSION_DIR: Final = ROOT / "content-versions" / "detection-taxii-cti-any-root"
CTI_STEMS: Final = ("bronze-taxii-cti", "bronze-taxii-cti-requests")
CTI_AT: Final = datetime.fromisoformat("2026-11-16T09:30:00+01:00")
CTI_MESSAGE: Final = (
    "capabilities: detection/bronze-taxii-cti v2, root-relative for any TAXII 2.1 API root "
    "(AN-038, the homelab's CTI source)"
)
CTI_JUSTIFICATION: Final = (
    "Detection reads the bank's own TAXII 2.1 server: the root-relative version of the "
    "taxii-cti notebooks takes the API root from the instance's endpoint URL and the "
    "collection from its readCollections (AN-038). Reads only; TEST at the mock world's "
    "OpenCTI-like tenant; the instance follows as demo version 2 of connectors (AN-039)."
)


class SetupError(Exception):
    """The demo setup cannot go on; the message says why (never a secret)."""


def cti_source_set(environ: dict[str, str] | None = None) -> bool:
    """Whether the homelab's CTI source is configured: all three settings or none."""
    found = os.environ if environ is None else environ
    given = [bool(found.get(key, "").strip()) for key in CTI_ENV]
    if any(given) and not all(given):
        missing = [key for key, ok in zip(CTI_ENV, given, strict=True) if not ok]
        raise SetupError(f"the CTI source is incomplete: {', '.join(missing)} missing")
    return all(given)


def cti_files(repo: Path, source: Path = CTI_VERSION_DIR) -> dict[str, bytes]:
    """The root-relative version's files at their paths in ``capabilities/detection/``
    (its README is documentation, not content). A link refuses the version."""
    folder = f"{FOLDER}/{Capability.DETECTION.value}"
    if not any(p.startswith(f"{folder}/") for p in _head_paths(repo)):
        raise SetupError(f"{folder}/ is not in the repository; run the baseline first")
    found = {
        path.replace(f"{FOLDER}/", f"{folder}/", 1): data
        for path, data in folder_files(source).items()
        if path != f"{FOLDER}/README.md"
    }
    if not found:
        raise SetupError(f"{source} holds no files")
    return found


def commit_cti(repo: Path, source: Path = CTI_VERSION_DIR) -> str | None:
    """One commit by admin1 with the root-relative version over ``capabilities/detection/``,
    unless the folder holds it already."""
    wanted = cti_files(repo, source)
    if all((repo / p).is_file() and (repo / p).read_bytes() == d for p, d in wanted.items()):
        return None
    for path, data in wanted.items():
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    _git(repo, "add", "--", *wanted)
    _git(repo, "commit", "-q", "-m", CTI_MESSAGE, when=CTI_AT)
    return _git(repo, "rev-parse", "HEAD")


def say(line: str) -> None:
    sys.stdout.write(f"{line}\n")
    sys.stdout.flush()


def _git(
    repo: Path,
    *args: str,
    when: datetime | None = None,
    check: bool = True,
    author: tuple[str, str] = AUTHOR,
) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
        "GIT_AUTHOR_NAME": author[0],
        "GIT_AUTHOR_EMAIL": author[1],
        "GIT_COMMITTER_NAME": author[0],
        "GIT_COMMITTER_EMAIL": author[1],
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


def folder_files(source: Path, prefix: str = FOLDER) -> dict[str, bytes]:
    """Every file below ``source`` by its path in the repository (``capabilities/...``),
    without caches. A symbolic link refuses the whole folder."""
    found: dict[str, bytes] = {}
    for path in sorted(source.rglob("*")):
        relative = path.relative_to(source)
        if SKIPPED_PARTS.intersection(relative.parts) or path.suffix == ".pyc":
            continue
        if path.is_symlink():
            raise SetupError(f"{path} is a symbolic link; nothing committed")
        if path.is_file():
            found[f"{prefix}/{relative.as_posix()}"] = path.read_bytes()
    return found


def shipped_files(source: Path, shipped: Path) -> dict[str, bytes]:
    """``capabilities/`` as it ships: ``source`` must hold exactly the files of ``shipped``
    (the folder the API's baseline reads), every capability folder must pass the folder
    rules and compile, or nothing is committed."""
    wanted = folder_files(source)
    if source.resolve() != shipped.resolve() and wanted != folder_files(shipped):
        raise SetupError(f"{source} is not the shipped capabilities/; nothing committed")
    snapshot = baseline.shipped(source)
    if snapshot is None or not snapshot.notebooks:
        raise SetupError(f"{source} holds no notebooks; nothing committed")
    refused = sorted(n for n, at in snapshot.notebooks.items() if not at.registrable)
    if refused:
        raise SetupError(f"notebooks the folder rules refuse: {', '.join(refused[:10])}")
    return wanted


def build_repository(target: Path) -> None:
    """A fresh, empty demo repository with the marker; one made by a demo script is
    replaced, anything else is refused."""
    if target.exists():
        if not (target / ".git" / MARKER).is_file() and any(target.iterdir()):
            raise SetupError(
                f"{target} exists and was not created by a demo script; not touching it"
            )
        shutil.rmtree(target)
    var = ROOT / "var"
    if target.is_relative_to(var):
        var.mkdir(exist_ok=True)
        ignore = var / ".gitignore"
        if not ignore.exists():
            ignore.write_text("# Local demo state (make demo-reset)\n*\n", encoding="utf-8")
    target.mkdir(parents=True)
    _git(target, "-c", "init.defaultBranch=main", "init", "-q")
    (target / ".git" / MARKER).write_text(
        "created by scripts/demo_capabilities.py\n", encoding="utf-8"
    )


def ensure_repository(target: Path) -> None:
    if (target / ".git").is_dir():
        return
    build_repository(target)


def _head_paths(repo: Path, folder: str = FOLDER) -> list[str]:
    if not _git(repo, "rev-parse", "--verify", "-q", "HEAD", check=False):
        return []
    listing = _git(repo, "ls-tree", "-r", "--name-only", "HEAD", "--", f"{folder}/")
    return sorted(line for line in listing.splitlines() if line)


def commit_content(repo: Path, wanted: dict[str, bytes]) -> str | None:
    """The baseline commit, only when the repository has no ``capabilities/`` yet."""
    if _head_paths(repo):
        return None
    for path, data in wanted.items():
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    _git(repo, "add", "--", FOLDER)
    _git(repo, "commit", "-q", "-m", BASELINE_MESSAGE, when=BASELINE_AT)
    return _git(repo, "rev-parse", "HEAD")


def move_tiers(repo: Path) -> tiers.MoveResult | None:
    """FT-012 on a demo repository from before the move: every notebook into its kind's
    folder, one commit of renames (``git mv``, the working tree follows) by the KNOTS
    release identity, as ``vs-notebooks move-tiers`` does on a content repository.
    ``None`` when nothing is at a flat path (idempotent). The sync of ``run_base`` follows
    at once and registers nothing new; the audit record is written there."""
    head = _git(repo, "rev-parse", "HEAD", check=False)
    moves = repository_tier_moves(_head_paths(repo))
    if not moves or not head:
        return None
    for old, new in sorted(moves.items()):
        (repo / new).parent.mkdir(parents=True, exist_ok=True)
        _git(repo, "mv", "--", old, new)
    who = tiers.release_identity(FlowApiSettings().author_domains)
    _git(
        repo,
        "commit",
        "-q",
        "-m",
        tiers.MOVE_SUBJECT,
        "-m",
        tiers.MOVE_TRAILER,
        author=(who.name, who.email),
    )
    return tiers.MoveResult(head=head, commit_sha=_git(repo, "rev-parse", "HEAD"), moves=moves)


def baseline_commit(repo: Path) -> str:
    found = _git(repo, "log", "--reverse", "--format=%H", "--", f"{FOLDER}/")
    if not found:
        raise SetupError("the repository has no commit with capabilities/")
    return found.splitlines()[0]


def change_files(repo: Path, change: Change, source: Path = CHANGES_DIR) -> dict[str, bytes]:
    """The change's files over the repository's ``capabilities/detection/``."""
    folder = f"{FOLDER}/{Capability.DETECTION.value}"
    if not any(p.startswith(f"{folder}/") for p in _head_paths(repo)):
        raise SetupError(f"{folder}/ is not in the repository; run the baseline first")
    found: dict[str, bytes] = {}
    for name in change.files:
        path = source / Capability.DETECTION.value / name
        if path.is_symlink() or not path.is_file():
            raise SetupError(f"{path} is missing or a link; nothing committed")
        found[f"{folder}/{name}"] = path.read_bytes()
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
    _git(repo, "add", "--", *wanted)
    _git(repo, "commit", "-q", "-m", change.message, when=CHANGES_AT)
    return _git(repo, "rev-parse", "HEAD")


def push(mode: str) -> str:
    """``DEMO_CONTENT_PUSH`` with ``KNOTS_CONTENT_FETCH=<mode>``: the repository's ``main``
    into the stack's content repository. Unset: nothing to push (the processes read the
    repository itself)."""
    command = os.environ.get(PUSH_ENV, "").strip()
    if not command:
        return "not pushed (DEMO_CONTENT_PUSH is not set)"
    argv = shlex.split(command)
    done = subprocess.run(  # noqa: S603 - the reset's own command line, no shell
        argv,
        env={**os.environ, "KNOTS_CONTENT_FETCH": mode},
        capture_output=True,
        check=False,
    )
    if done.returncode != 0:
        error = done.stderr.decode(errors="replace").strip().splitlines()[-3:]
        raise SetupError(f"the push into the content repository failed: {' / '.join(error)}")
    return f"pushed into the stack's content repository ({mode})"


async def native_world(url: str, secrets_file: Path) -> list[str]:
    """PROD's Defender XDR in its native shape (``POST /_world/prod/native``). The admin
    token never leaves the request."""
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
    url = DbSettings().database_url.get_secret_value()
    try:
        require_demo_database(url)
    except NotLocalError as error:
        raise SetupError(f"{error}; the demo setup is for local demo databases only") from None
    return url


class AppRoleSession(Session):
    """Every transaction works as ``app_rw``, like the API."""


class SystemAppRoleSession(SystemScopedSession):
    """The worker's sessions (system scope), as ``app_rw``."""


@event.listens_for(AppRoleSession, "after_begin")
@event.listens_for(SystemAppRoleSession, "after_begin")
def _app_role(session: Session, transaction: SessionTransaction, connection: Connection) -> None:
    connection.execute(text(f"SET LOCAL ROLE {APP_ROLE}"))


async def principal_of(
    sessions: async_sessionmaker[AsyncSession], user_id: str, role: Role
) -> Principal:
    """The seeded user as a request would see them: the always-active roles they are
    eligible for plus ``role``, which must be one of their eligible roles."""
    async with sessions() as session, session.begin():
        user = await session.scalar(select(db.User).where(db.User.id == user_id))
    if user is None or not user.active:
        raise SetupError(f"{user_id} is not an active user; seed the demo first")
    eligible = frozenset(Role(r) for r in user.roles if r in Role.__members__.values())
    if role not in eligible:
        raise SetupError(f"{user_id} is not an active {role.value}; seed the demo first")
    return Principal(
        user_id=user_id,
        display_name=user.display_name,
        roles=(eligible & ALWAYS_ACTIVE) | {role},
        group_ids=frozenset(user.group_ids or ()),
        session_id="demo-setup",
        max_classification=Classification.INTERNAL,
    )


def _reason(error: ApiError) -> str:
    reason = error.details.get("reason")
    return f"{error.status} {reason}" if reason else f"{error.status} {error.message}"


def _split(notebook_id: str) -> tuple[Capability, str]:
    capability, stem = notebook_id.split("/", 1)
    return Capability(capability), stem


def refused_for_good(
    refusal: NotebookGateRefusal | None, endings: tuple[str, ...] = REFUSED_FOR_GOOD
) -> bool:
    """A gate refusal that waiting for the worker cannot lift."""
    return refusal is not None and (
        refusal is BANK_RULES_MISSING or refusal.value.endswith(endings)
    )


def lint_missing(snapshot: Snapshot, brings: str) -> str:
    """The problem of a process without the bank's lint rules, and the step that brings them."""
    return (
        f"lint: {why_unbound(snapshot)}; every promotion gate refuses lint_config_unavailable; "
        f"{brings}"
    )


async def chain_audit(url: str) -> int:
    """Chain every pending outbox event into the audit trail, as the audit writer and
    ``vs-config activate`` do (``vibesoar_audit.writer.append_all`` as ``audit_append``):
    the number chained. Before the stack starts no audit writer runs, and a process loads
    a configuration version only once the record of its activation is chained (CF-T7)."""
    settings = AuditSettings()
    engine = async_engine(url)
    try:
        async with AsyncSession(engine) as session, session.begin():
            return await session.run_sync(
                lambda s: append_all(s, role=settings.db_role, chain_id=settings.chain_id)
            )
    finally:
        await engine.dispose()


def is_record_notebook_id(notebook_id: str) -> bool:
    """A Silver notebook of a record source (NB-031, NB-032), not a moved normalise flow."""
    _, stem = _split(notebook_id)
    return stem.startswith("silver-") and is_record_source(stem.removeprefix("silver-"))


def is_live_flow(notebook_id: str) -> bool:
    """The flow kinds the live stories run on from the first poll: the moved normalise
    flows, the Decide and the Enrich notebooks (not the Silver record notebooks, not Gold)."""
    _, stem = _split(notebook_id)
    kind = kind_of_stem(stem)
    if kind in REQUEST_KINDS or kind is NotebookKind.GOLD or kind is None:
        return False
    return not is_record_notebook_id(notebook_id)


@dataclass
class Setup:
    sessions: async_sessionmaker[AsyncSession]
    jobs: JobContext
    repository: LocalGitRepository
    flows: FlowApiSettings
    content: ConnectorContentSettings
    settings: NotebookSettings
    author: Principal
    promoter: Principal
    problems: list[str] = field(default_factory=list)

    async def as_user[T](
        self, principal: Principal, step: Callable[[AsyncSession], Awaitable[T]]
    ) -> T:
        """One transaction as ``principal``, row level security applied as for a request."""
        async with self.sessions() as session, session.begin():
            await apply_row_security(session, principal)
            return await step(session)

    @asynccontextmanager
    async def bank_lint(self, brings: str) -> AsyncIterator[Snapshot]:
        """The ``lint`` version in PROD, loaded by this process and bound for its gates as
        the API binds it for a request (AN-098, ``content_lint_bank.process``). Without one
        nothing is bound (G16): every gate refuses ``lint_config_unavailable``, and the
        problem names the step that brings it (``brings``)."""
        async with prod_lint(
            self.sessions,
            repository=str(self.flows.repository),
            instance=f"{LINT_PROCESS}:{os.getpid()}",
            wait_seconds=LINT_WAIT_SECONDS,
        ) as snapshot:
            if snapshot.loaded is None:
                self.problems.append(lint_missing(snapshot, brings))
            else:
                say(f"The bank's lint rules: {snapshot.loaded.label} in PROD, loaded and bound")
            yield snapshot

    async def configuration(self, url: str) -> None:
        """Version 1 in PROD of every configuration domain that has no activation, as the
        API's first start and the step ``config`` do (``config.activation.ensure_baseline``,
        actor KNOTS), so ``lint`` is in PROD before the first gated promotion of this step;
        then the audit trail is chained (:func:`chain_audit`)."""
        async with self.sessions() as session, session.begin():
            activated = await config_activation.ensure_baseline(session, datetime.now(UTC))
        say(
            "Configuration in PROD: version 1 activated (KNOTS) for "
            + ", ".join(d.value for d in activated)
            if activated
            else "Configuration in PROD: already active"
        )
        say(f"Audit trail: {await chain_audit(url)} pending records chained")

    async def notebook(self, notebook_id: str) -> Notebook | None:
        capability, stem = _split(notebook_id)
        try:
            return await self.as_user(
                self.author,
                lambda s: reading.get_notebook(s, self.author, capability, stem, self.repository),
            )
        except ApiError as error:
            if error.status == 404:
                return None
            raise

    async def newest(self, notebook_id: str) -> NotebookVersion | None:
        found = await self.notebook(notebook_id)
        if found is None or not found.versions:
            return None
        return max(found.versions, key=lambda v: v.version)

    async def detail(
        self, notebook_id: str, number: int, principal: Principal
    ) -> NotebookVersion | None:
        """The version with every hash the gate binds (test, requests, code), as the
        version page shows it to the person who reviews it."""
        capability, stem = _split(notebook_id)
        try:
            found = await self.as_user(
                principal,
                lambda s: reading.get_version(
                    s,
                    principal,
                    self.content,
                    self.settings,
                    capability,
                    stem,
                    number,
                    self.repository,
                ),
            )
        except ApiError as error:
            self.problems.append(f"{notebook_id} v{number}: not readable ({_reason(error)})")
            return None
        return found.version

    async def gate(self, notebook_id: str, number: int) -> NotebookPromotionGate:
        capability, stem = _split(notebook_id)
        return await self.as_user(
            self.promoter,
            lambda s: lifecycle.promotion_gate(
                s,
                self.promoter,
                self.flows,
                self.content,
                self.settings,
                capability,
                stem,
                number,
                self.repository,
                datetime.now(UTC),
            ),
        )

    async def flow_kind_ids(self) -> list[str]:
        """Every notebook of a flow kind the sync registered (``<capability>/<stem>``)."""
        async with self.sessions() as session, session.begin():
            await apply_row_security(session, self.author)
            rows = await session.scalars(
                select(db.Flow).where(db.Flow.notebook_stem.is_not(None)).order_by(db.Flow.id)
            )
            return [f"{f.capability_id.value}/{f.notebook_stem}" for f in rows if f.capability_id]

    async def sync(self) -> list[str]:
        result = await self.as_user(
            self.author,
            lambda s: sync.sync(
                s, self.author, self.repository, self.flows, self.content, datetime.now(UTC)
            ),
        )
        for refused in result.refused:
            self.problems.append(f"sync refused {refused.path}: {refused.reason.value}")
        return [f"{r.notebook_id} v{r.version}" for r in result.registered]

    async def unit_tests(self, notebook_ids: Sequence[str]) -> None:
        """The test of every draft version of a flow kind in the flow sandbox, as the
        worker's ``vibesoar.notebooks.test_version`` (the queued job finds it done)."""
        for notebook_id in notebook_ids:
            version = await self.newest(notebook_id)
            if version is None or version.status is not NotebookVersionStatus.DRAFT:
                continue
            report = await unit_test_flow_version(self.jobs, notebook_id, version.version)
            if report is not None and not report.sufficient:
                first = report.summary.splitlines()[0][:200] if report.summary else ""
                self.problems.append(
                    f"{notebook_id} v{version.version}: test "
                    f"{'passed' if report.passed else 'failed'}, coverage "
                    f"{report.coverage_percent:.2f} % ({first})"
                )

    async def deploy(
        self,
        notebook_id: str,
        version: NotebookVersion,
        why: str,
        *,
        until: float | None = None,
    ) -> bool:
        """admin1 deploys to TEST. With ``until``: while the worker's tests of a request
        notebook are still running (``test_insufficient``), ask again until then. A test
        that ran and failed is final: no second ask."""
        capability, stem = _split(notebook_id)
        body = NotebookDeploy(
            commit_sha=version.commit_sha,
            notebook_sha256=version.notebook_sha256,
            justification=why,
            note=NOTE,
        )
        while True:
            try:
                await self.as_user(
                    self.author,
                    lambda s: lifecycle.deploy(
                        s,
                        self.author,
                        self.flows,
                        self.content,
                        capability,
                        stem,
                        version.version,
                        body,
                        self.repository,
                        datetime.now(UTC),
                    ),
                )
            except ApiError as error:
                waiting = error.details.get("reason") == "test_insufficient"
                if waiting:
                    now = await self.newest(notebook_id)
                    report = None if now is None else now.test_report
                    waiting = report is None or report.passed
                if waiting and until is not None and time.monotonic() < until:
                    await asyncio.sleep(WAIT_SECONDS)
                    continue
                self.problems.append(
                    f"{notebook_id} v{version.version}: deploy refused ({_reason(error)})"
                )
                return False
            return True

    async def test_in_process(self, notebook_id: str, number: int) -> bool:
        """The TEST pipeline and the scenarios of a version in TEST, as the worker's jobs
        ``vibesoar.notebooks.run_test_pipeline`` and ``run_scenarios`` run them."""
        status = await run_flow_test_pipeline(self.jobs, notebook_id, number)
        if status is None or status.value != "succeeded":
            self.problems.append(f"{notebook_id} v{number}: TEST pipeline {status}")
            return False
        capability, stem = _split(notebook_id)
        async with self.sessions() as session, session.begin():
            await apply_row_security(session, self.author)
            flow = await flow_row(session, capability, stem)
            run_ids = (
                []
                if flow is None
                else list(
                    await session.scalars(
                        select(db.ScenarioRun.id).where(
                            db.ScenarioRun.flow_id == flow.id,
                            db.ScenarioRun.version == number,
                            db.ScenarioRun.status == ScenarioRunStatus.RUNNING,
                        )
                    )
                )
            )
        if run_ids:
            statuses = await execute_scenario_runs(self.jobs, notebook_id, run_ids)
            failed = [s for s in statuses if s is not ScenarioRunStatus.PASSED]
            if failed or len(statuses) != len(run_ids):
                self.problems.append(
                    f"{notebook_id} v{number}: scenarios {len(statuses) - len(failed)} of "
                    f"{len(run_ids)} passed"
                )
                return False
        return True

    async def promote(
        self,
        notebook_id: str,
        number: int,
        gate: NotebookPromotionGate,
        why: str,
        equivalence_run_id: str | None = None,
    ) -> bool:
        capability, stem = _split(notebook_id)
        version = await self.detail(notebook_id, number, self.promoter)
        if version is None or version.test_sha256 is None:
            self.problems.append(f"{notebook_id} v{number}: no tested version to promote")
            return False
        shadow = next((c for c in gate.checks if c.name is NotebookGateCheckName.SHADOW), None)
        body = NotebookPromote(
            commit_sha=version.commit_sha,
            notebook_sha256=version.notebook_sha256,
            test_sha256=version.test_sha256,
            requests_sha256=version.requests_sha256,
            reviewed_shadow_run_ids=[] if shadow is None else list(shadow.shadow_run_ids),
            equivalence_run_id=equivalence_run_id,
            justification=why,
            restore_previous=RestorePrevious.ALLOWED,
            note=f"{NOTE} Reviewed the gate and its evidence.",
        )
        try:
            await self.as_user(
                self.promoter,
                lambda s: lifecycle.promote(
                    s,
                    self.promoter,
                    self.flows,
                    self.content,
                    self.settings,
                    capability,
                    stem,
                    number,
                    body,
                    self.repository,
                    datetime.now(UTC),
                ),
            )
        except ApiError as error:
            self.problems.append(f"{notebook_id} v{number}: promotion refused ({_reason(error)})")
            return False
        return True

    async def enable(self, notebook_id: str, why: str) -> None:
        capability, stem = _split(notebook_id)
        async with self.sessions() as session, session.begin():
            await apply_row_security(session, self.author)
            flow = await flow_row(session, capability, stem)
            if flow is None or flow.enabled:
                return
            flow_id = flow.id
        await self.as_user(
            self.author,
            lambda s: flow_service.toggle(
                s,
                self.author,
                flow_id,
                FlowToggle(reason=why),
                enabled=True,
                now=datetime.now(UTC),
                settings=self.flows,
            ),
        )

    async def release_live(self, notebook_id: str) -> str:
        """A live flow notebook in PROD and enabled: deploy, TEST pipeline and scenarios in
        process, the gate, admin2's promotion, admin1's enable."""
        found = await self.notebook(notebook_id)
        if found is None:
            self.problems.append(f"{notebook_id}: not registered")
            return "missing"
        if found.prod_version is None:
            version = max(found.versions, key=lambda v: v.version, default=None)
            if version is None:
                self.problems.append(f"{notebook_id}: no version")
                return "missing"
            if version.status is NotebookVersionStatus.VALIDATED:
                why = (
                    f"Demo reset (NB-060): {notebook_id} v{version.version}, the shipped "
                    "notebook, runs in TEST; its test passed at 100 %, its TEST pipeline and "
                    "scenarios run next."
                )
                if not await self.deploy(notebook_id, version, why):
                    return "deploy refused"
            elif version.status is not NotebookVersionStatus.IN_TEST:
                self.problems.append(f"{notebook_id} v{version.version}: {version.status.value}")
                return version.status.value
            if not await self.test_in_process(notebook_id, version.version):
                return "TEST failed"
            gate = await self.gate(notebook_id, version.version)
            if not gate.allowed:
                open_checks = [
                    f"{c.name.value}:{c.refusal.value if c.refusal else '?'}"
                    for c in gate.checks
                    if not c.passed and not c.waived
                ]
                self.problems.append(f"{notebook_id} v{version.version}: gate {open_checks}")
                return "gate refused"
            why = (
                f"Demo reset (NB-060): reviewed {notebook_id} v{version.version}: its test, "
                "its TEST pipeline and its scenarios passed; the first version in PROD."
            )
            if not await self.promote(notebook_id, version.version, gate, why):
                return "promotion refused"
        await self.enable(
            notebook_id, f"Demo reset (NB-060): {notebook_id} is in PROD; the live demo runs on it."
        )
        found = await self.notebook(notebook_id)
        prod = None if found is None else found.prod_version
        return f"PROD v{prod}" if prod is not None else "not in PROD"

    async def wait_gate(
        self, notebook_id: str, number: int, deadline: float, *, gold: bool = False
    ) -> NotebookPromotionGate | None:
        """The gate of a version in TEST once the worker's checks ran: ``None`` when a check
        failed or the wait ran out. For Gold the equivalence check is left open (the
        equivalence run comes next)."""
        while True:
            gate = await self.gate(notebook_id, number)
            open_checks = [
                c
                for c in gate.checks
                if not c.passed
                and not c.waived
                and not (gold and c.name is NotebookGateCheckName.EQUIVALENCE)
            ]
            if not open_checks:
                return gate
            failed = [
                c for c in open_checks if refused_for_good(c.refusal, ("_failed", "_invalid"))
            ]
            if failed or time.monotonic() > deadline:
                codes = ", ".join(
                    f"{c.name.value}:{c.refusal.value if c.refusal else '?'}" for c in open_checks
                )
                self.problems.append(f"{notebook_id} v{number}: gate {codes}")
                return None
            await asyncio.sleep(WAIT_SECONDS)

    async def to_test(self, notebook_id: str, why: str) -> NotebookVersion | None:
        """The newest version in TEST (deployed now if it is only validated); ``None`` when
        it is in PROD already or cannot go."""
        version = await self.newest(notebook_id)
        if version is None:
            self.problems.append(f"{notebook_id}: not registered")
            return None
        if version.status in (NotebookVersionStatus.IN_PROD, NotebookVersionStatus.DEGRADED):
            return None
        if version.status is NotebookVersionStatus.VALIDATED:
            if not await self.deploy(notebook_id, version, why):
                return None
            return await self.newest(notebook_id)
        if version.status is NotebookVersionStatus.IN_TEST:
            return version
        self.problems.append(f"{notebook_id} v{version.version}: {version.status.value}")
        return None

    async def silver_records(self, deadline: float) -> None:
        ids = [n for n in await self.flow_kind_ids() if is_record_notebook_id(n)]
        waiting: list[tuple[str, int]] = []
        for notebook_id in ids:
            why = (
                f"Demo reset (NB-060): {notebook_id}, the shipped Silver record notebook, runs "
                "in TEST; its TEST pipeline and scenarios run next."
            )
            version = await self.to_test(notebook_id, why)
            if version is not None:
                waiting.append((notebook_id, version.version))
        for notebook_id, number in waiting:
            gate = await self.wait_gate(notebook_id, number, deadline)
            if gate is None:
                continue
            why = (
                f"Demo reset (NB-060): reviewed {notebook_id} v{number}: its test, TEST "
                "pipeline and scenarios passed; its records feed the capabilities' Gold."
            )
            if await self.promote(notebook_id, number, gate, why):
                say(f"  {notebook_id} v{number}: promoted by admin2")
        for notebook_id in ids:
            found = await self.notebook(notebook_id)
            if found is not None and found.prod_version is not None:
                await self.enable(
                    notebook_id,
                    f"Demo reset (NB-060): {notebook_id} v{found.prod_version} is in PROD; its "
                    "records feed the capabilities' Gold.",
                )

    async def sources_read(self, capability: Capability, deadline: float) -> bool:
        """Every source the capability's consumers degrade on had a successful scheduled
        read (the worker's ``scheduled_reads``)."""
        wanted = CONSUMER_SOURCES.get(capability, ())
        while True:
            async with self.jobs.sessions() as session, session.begin():
                rows = await session.scalars(
                    select(db.ScheduledRead).where(db.ScheduledRead.source_id.in_(wanted))
                )
                done = {r.source_id for r in rows if r.status == READ_SUCCEEDED}
            if done >= set(wanted):
                return True
            if time.monotonic() > deadline:
                missing = ", ".join(sorted(set(wanted) - done))
                self.problems.append(
                    f"{capability.value}: no successful scheduled read of {missing}"
                )
                return False
            await asyncio.sleep(WAIT_SECONDS)

    async def equivalence(
        self, capability: Capability, number: int, why: str, deadline: float
    ) -> GoldEquivalenceRun | None:
        """admin1's equivalence run of Gold ``number``: a passing one with at least one
        output compared and none differing, asked again after a failed one."""
        last: GoldEquivalenceRun | None = None
        for _ in range(EQUIVALENCE_TRIES):
            body = GoldEquivalenceRunCreate(gold_version=number, justification=why)

            async def start(
                s: AsyncSession, b: GoldEquivalenceRunCreate = body
            ) -> GoldEquivalenceRun:
                return await switch.start_equivalence(
                    s, self.author, capability, b, datetime.now(UTC)
                )

            try:
                started = await self.as_user(self.author, start)
            except ApiError as error:
                self.problems.append(
                    f"{capability.value}/gold v{number}: equivalence run refused ({_reason(error)})"
                )
                return None
            while True:
                runs = await self.as_user(
                    self.author, lambda s: switch.list_equivalence(s, self.author, capability)
                )
                last = next((r for r in runs if r.id == started.id), None)
                if last is not None and last.status is not EquivalenceRunStatus.RUNNING:
                    break
                if time.monotonic() > deadline:
                    self.problems.append(
                        f"{capability.value}/gold v{number}: equivalence still running"
                    )
                    return None
                await asyncio.sleep(WAIT_SECONDS / 2)
            say(
                f"  {capability.value}/gold v{number}: equivalence run {last.id} "
                f"{last.status.value}, compared {last.compared}, differing {last.differing}"
            )
            if last.status is EquivalenceRunStatus.PASSED and last.compared > 0:
                return last
            if not last.consumers or time.monotonic() > deadline:
                break
            await asyncio.sleep(60)
        self.problems.append(
            f"{capability.value}/gold v{number}: no passing equivalence run"
            + ("" if last is None else f" (last {last.status.value}, differing {last.differing})")
        )
        return None

    async def switch_state(self, capability: Capability) -> CapabilitySwitchMode:
        async with self.jobs.sessions() as session, session.begin():
            row = await switch.latest_switch(session, capability)
        return CapabilitySwitchMode.LEGACY if row is None else row.mode

    async def gold(self, deadline: float) -> None:
        candidates: dict[Capability, int] = {}
        for capability in Capability:
            notebook_id = f"{capability.value}/{GOLD_STEM}"
            if await self.notebook(notebook_id) is None:
                continue
            why = (
                f"Demo reset (NB-060): {notebook_id}, the shipped Gold notebook, runs in TEST; "
                "its TEST pipeline, its scenarios and its equivalence run come next."
            )
            version = await self.to_test(notebook_id, why)
            if version is not None:
                candidates[capability] = version.version
        for capability in SWITCHED:
            notebook_id = f"{capability.value}/{GOLD_STEM}"
            number = candidates.get(capability)
            if number is not None:
                gate = await self.wait_gate(notebook_id, number, deadline, gold=True)
                if gate is None or not await self.sources_read(capability, deadline):
                    continue
                run = await self.equivalence(
                    capability,
                    number,
                    f"Demo reset (NB-060): the candidate {notebook_id} v{number} against "
                    "today's consumers on PROD data, the promotion gate's evidence.",
                    deadline,
                )
                if run is None:
                    continue
                gate = await self.gate(notebook_id, number)
                if not gate.allowed:
                    codes = [
                        f"{c.name.value}:{c.refusal.value if c.refusal else '?'}"
                        for c in gate.checks
                        if not c.passed and not c.waived
                    ]
                    self.problems.append(f"{notebook_id} v{number}: gate {codes}")
                    continue
                why = (
                    f"Demo reset (NB-060): reviewed {notebook_id} v{number}: tests, scenarios, "
                    f"its TEST pipeline and its passing equivalence run {run.id}."
                )
                if not await self.promote(notebook_id, number, gate, why, run.id):
                    continue
                say(f"  {notebook_id} v{number}: promoted by admin2")
            await self.switch_on(capability, deadline)

    async def switch_on(self, capability: Capability, deadline: float) -> None:
        if await self.switch_state(capability) is CapabilitySwitchMode.GOLD:
            say(f"  {capability.value}: gold already")
            return
        async with self.jobs.sessions() as session, session.begin():
            prod = await switch.prod_gold_version(session, capability)
        if prod is None:
            self.problems.append(f"{capability.value}: no Gold version in PROD to switch to")
            return
        if not await self.sources_read(capability, deadline):
            return
        run = await self.equivalence(
            capability,
            prod,
            f"Demo reset (NB-060): {capability.value}'s consumers read Gold; the equivalence run "
            "compares their output with the switch on and off on PROD data.",
            deadline,
        )
        if run is None:
            return
        body = CapabilitySwitch(
            mode=CapabilitySwitchMode.GOLD,
            gold_version=prod,
            equivalence_run_id=run.id,
            justification=(
                f"Demo reset (NB-060): reviewed equivalence run {run.id} of {capability.value} "
                "(passed, no consumer differs); switching its consumers to Gold."
            ),
        )
        try:
            state = await self.as_user(
                self.promoter,
                lambda s: switch.switch(s, self.promoter, capability, body, datetime.now(UTC)),
            )
        except ApiError as error:
            self.problems.append(f"{capability.value}: switch refused ({_reason(error)})")
            return
        say(
            f"  {capability.value}: {state.mode.value} v{state.gold_version} by {state.switched_by}"
        )

    async def wait_validated(self, notebook_id: str, deadline: float) -> NotebookVersion | None:
        """The newest version once the worker's tests ran (``validated``) or it is past them."""
        while True:
            version = await self.newest(notebook_id)
            if version is not None and version.status is not NotebookVersionStatus.DRAFT:
                return version
            if time.monotonic() > deadline:
                self.problems.append(f"{notebook_id}: its tests did not finish")
                return None
            await asyncio.sleep(WAIT_SECONDS)

    async def change(self, change: Change, deadline: float, owner: Principal) -> None:
        notebook_id = f"{Capability.DETECTION.value}/{change.stem}"
        version = await self.wait_validated(notebook_id, deadline)
        if version is None:
            return
        if version.status in (NotebookVersionStatus.IN_PROD, NotebookVersionStatus.DEGRADED):
            say(f"  {notebook_id} v{version.version}: {version.status.value} already")
            return
        if version.version < 2:
            self.problems.append(f"{notebook_id}: the sync registered no version 2")
            return
        if version.status is NotebookVersionStatus.VALIDATED:
            if not await self.deploy(notebook_id, version, change.justification, until=deadline):
                return
            say(f"  {notebook_id} v{version.version}: in TEST, deployed by admin1")
        elif version.status is not NotebookVersionStatus.IN_TEST:
            self.problems.append(f"{notebook_id} v{version.version}: {version.status.value}")
            return
        number = version.version
        while True:
            gate = await self.gate(notebook_id, number)
            open_checks = [c for c in gate.checks if not c.passed and not c.waived]
            if not open_checks:
                break
            names = {c.name for c in open_checks}
            if names == {NotebookGateCheckName.OWNER_APPROVAL}:
                if not await self.approve(notebook_id, number, owner):
                    return
                continue
            failed = [c for c in open_checks if refused_for_good(c.refusal)]
            if failed or time.monotonic() > deadline:
                codes = ", ".join(
                    f"{c.name.value}:{c.refusal.value if c.refusal else '?'}" for c in open_checks
                )
                self.problems.append(f"{notebook_id} v{number}: gate {codes}")
                return
            await asyncio.sleep(WAIT_SECONDS)
        why = (
            f"Demo change (NB-051): reviewed {notebook_id} v{number}: its tests, scenarios, "
            "shadow and approvals as the gate shows them."
        )
        if await self.promote(notebook_id, number, gate, why):
            say(f"  {notebook_id} v{number}: promoted by admin2")

    async def approve(
        self, notebook_id: str, number: int, owner: Principal, justification: str | None = None
    ) -> bool:
        """The owner's approval of a version.

        Team membership comes from the IdP only (ADR 0017, C12): KNOTS knows it from the
        person's last sign-in. Nothing here grants it.
        """
        capability, stem = _split(notebook_id)
        if not rules.owner_approver(owner, self.content.owner_group):
            self.problems.append(
                f"{notebook_id} v{number}: {owner.user_id} is not in the owner team "
                f"{self.content.owner_group} as KNOTS last saw them (sign in once as "
                f"{owner.user_id}, then run --changes again)"
            )
            return False
        version = await self.detail(notebook_id, number, owner)
        if version is None:
            return False
        body = NotebookOwnerApprove(
            notebook_sha256=version.notebook_sha256,
            requests_sha256=version.requests_sha256,
            code_sha256=version.code_sha256,
            justification=justification
            or (
                f"CISO office (owner team): reviewed {notebook_id} v{number}: what the action "
                "does to a device changes; the lookup by name and the refusal of a non-unique "
                "name are what the bank needs."
            ),
            note=NOTE,
        )
        try:
            await self.as_user(
                owner,
                lambda s: lifecycle.approve_owner(
                    s,
                    owner,
                    self.content,
                    self.settings,
                    capability,
                    stem,
                    number,
                    body,
                    self.repository,
                    datetime.now(UTC),
                ),
            )
        except ApiError as error:
            self.problems.append(
                f"{notebook_id} v{number}: owner approval refused ({_reason(error)})"
            )
            return False
        say(f"  {notebook_id} v{number}: approved by {owner.user_id} (owner team)")
        return True

    async def _runs(
        self,
        notebook_id: str,
        number: int,
        table: type[db.ConnectorTestRun] | type[db.ConnectorScenarioRun],
    ) -> list[uuid.UUID]:
        """The ``running`` test or scenario runs of a request notebook's version: the rows
        the API opened for the worker's jobs."""
        connector_id = notebook_id.replace("/", "--", 1)
        async with self.jobs.sessions() as session, session.begin():
            version_id = await session.scalar(
                select(db.ConnectorVersion.id).where(
                    db.ConnectorVersion.connector_id == connector_id,
                    db.ConnectorVersion.version == number,
                )
            )
            if version_id is None:
                return []
            return list(
                await session.scalars(
                    select(table.id).where(
                        table.version_id == version_id,
                        table.status == ConnectorRunStatus.RUNNING,
                    )
                )
            )

    async def _test_job(self, notebook_id: str, number: int) -> bool:
        """The worker's test job (``vibesoar.notebooks.run_tests``) on every ``running`` test
        run of the version, in process: the sync's (unit tests, replay, the TEST pipeline)
        and the deploy's (the TEST pipeline in TEST). ``False`` when one did not pass."""
        pending = await self._runs(notebook_id, number, db.ConnectorTestRun)
        if not pending:
            return True
        tested = await execute_test_runs(self.jobs, notebook_id, pending)
        failed = [o for o in tested if o.status is not ConnectorRunStatus.PASSED]
        if len(tested) != len(pending) or failed:
            self.problems.append(
                f"{notebook_id} v{number}: test job {len(tested) - len(failed)} of "
                f"{len(pending)} runs passed"
            )
            return False
        return True

    async def release_cti(self, notebook_id: str, owner: Principal) -> str:
        """The root-relative version of a ``taxii-cti`` Bronze notebook through its life
        cycle, the worker's jobs in process: test, deploy, checks and scenarios, the owner
        approval where the gate asks for it, the promotion once the gate allows it.

        The deploy opens its own TEST run (``vibesoar.notebooks.run_tests``: the TEST
        pipeline in the TEST environment) next to the sync's: the worker's job, in process.
        Evidence only the running worker gathers (the read shadow against PROD) is reported,
        never waived; the version then waits in TEST."""
        version = await self.newest(notebook_id)
        if version is None or version.version < 2:
            self.problems.append(f"{notebook_id}: the sync registered no root-relative version")
            return "missing"
        number = version.version
        if version.status in (NotebookVersionStatus.IN_PROD, NotebookVersionStatus.DEGRADED):
            return f"v{number} {version.status.value} already"
        if not await self._test_job(notebook_id, number):
            return "test failed"
        found = await self.newest(notebook_id)
        if found is not None:
            version = found
        if version.status in (NotebookVersionStatus.VALIDATED, NotebookVersionStatus.DRAFT):
            if not await self.deploy(notebook_id, version, CTI_JUSTIFICATION):
                return "deploy refused"
            say(f"  {notebook_id} v{number}: in TEST, deployed by admin1")
        elif version.status is not NotebookVersionStatus.IN_TEST:
            self.problems.append(f"{notebook_id} v{number}: {version.status.value}")
            return version.status.value
        if not await self._test_job(notebook_id, number):
            return "TEST failed"
        runs = await self._runs(notebook_id, number, db.ConnectorScenarioRun)
        statuses = await execute_scenario_runs(self.jobs, notebook_id, runs)
        failed_runs = [s for s in statuses if s is not ConnectorRunStatus.PASSED]
        if failed_runs or len(statuses) != len(runs):
            self.problems.append(
                f"{notebook_id} v{number}: checks and scenarios "
                f"{len(statuses) - len(failed_runs)} of {len(runs)} passed"
            )
            return "TEST failed"
        approved = False
        while True:
            gate = await self.gate(notebook_id, number)
            open_checks = [c for c in gate.checks if not c.passed and not c.waived]
            if not open_checks:
                break
            names = {c.name for c in open_checks}
            if NotebookGateCheckName.OWNER_APPROVAL in names and not approved:
                approved = True
                if not await self.approve(notebook_id, number, owner, CTI_OWNER_NOTE):
                    return "owner approval refused"
                continue
            codes = ", ".join(
                f"{c.name.value}:{c.refusal.value if c.refusal else '?'}" for c in open_checks
            )
            blocking = [c for c in open_checks if refused_for_good(c.refusal)]
            if blocking or NotebookGateCheckName.OWNER_APPROVAL in names:
                self.problems.append(f"{notebook_id} v{number}: gate {codes}")
                return "gate refused"
            sys.stderr.write(
                f"demo_capabilities: {notebook_id} v{number} waits in TEST for {codes}\n"
            )
            return f"v{number} in TEST, waiting for {codes}"
        why = (
            f"Demo reset (AN-039): reviewed {notebook_id} v{number}: its tests, checks, "
            "scenarios and approvals as the gate shows them."
        )
        if not await self.promote(notebook_id, number, gate, why):
            return "promotion refused"
        return f"v{number} promoted to PROD by admin2"

    async def summary(self) -> list[str]:
        """Every notebook with its PROD version; the problems of the reset's end state."""
        async with self.jobs.sessions() as session, session.begin():
            flows = list(
                await session.scalars(select(db.Flow).where(db.Flow.notebook_stem.is_not(None)))
            )
            versions = list(await session.scalars(select(db.FlowVersion)))
            connectors = list(
                await session.scalars(
                    select(db.ConnectorVersion).where(db.ConnectorVersion.connector_id.like("%--%"))
                )
            )
            modes = {c: await switch.latest_switch(session, c) for c in Capability}
        lines: list[str] = []
        prod_flow = {v.flow_id for v in versions if v.environment is FlowEnvironment.PROD}
        test_flow = {v.flow_id for v in versions if v.environment is FlowEnvironment.TEST}
        for flow in sorted(flows, key=lambda f: f.id):
            place = "PROD" if flow.id in prod_flow else "TEST" if flow.id in test_flow else "-"
            lines.append(f"  {flow.id:<48} {place:<5} {'enabled' if flow.enabled else 'disabled'}")
        prod_connectors = {
            v.connector_id for v in connectors if v.status.value in ("in_prod", "degraded")
        }
        every = {v.connector_id for v in connectors}
        lines.append(
            "  request notebooks (Bronze, requests, Act) in PROD: "
            f"{len(prod_connectors)} of {len(every)}"
        )
        for capability, row in modes.items():
            if capability in CAPABILITY_SWITCHES:
                lines.append(
                    f"  switch {capability.value}: {'legacy' if row is None else row.mode.value}"
                )
        return lines


CAPABILITY_SWITCHES: Final = frozenset({*SWITCHED, Capability.SANDBOX})
CTI_OWNER_NOTE: Final = (
    "CISO office (owner team): reviewed the root-relative taxii-cti notebooks: they read the "
    "same objects from the instance's API root and read collection; where KNOTS reads is "
    "the connectors version's, approved there."
)


async def _setup(url: str, repository: Path) -> tuple[Setup, Callable[[], Awaitable[None]]]:
    engine = async_engine(url)
    sessions = async_sessionmaker(engine, expire_on_commit=False, sync_session_class=AppRoleSession)
    system = async_sessionmaker(
        engine, expire_on_commit=False, sync_session_class=SystemAppRoleSession
    )
    flows = FlowApiSettings(repository=repository)
    repo = open_content(flows)
    setup = Setup(
        sessions=sessions,
        jobs=JobContext(sessions=system, repository=repo),
        repository=repo,
        flows=flows,
        content=ConnectorContentSettings(),
        settings=NotebookSettings(),
        author=await principal_of(sessions, AUTHOR_ID, Role.PLATFORM_ADMIN),
        promoter=await principal_of(sessions, PROMOTER_ID, Role.PLATFORM_ADMIN),
    )
    return setup, engine.dispose


async def fresh_database(url: str) -> bool:
    """Whether the database knows no notebook commit yet (a reset's new world)."""
    engine = async_engine(url)
    try:
        sessions = async_sessionmaker(
            engine, expire_on_commit=False, sync_session_class=SystemAppRoleSession
        )
        async with sessions() as session, session.begin():
            return not await sync.known_commits(session)
    finally:
        await engine.dispose()


async def run_base(
    url: str, repository: Path, moved: tiers.MoveResult | None = None, *, cti: bool = False
) -> int:
    setup, close = await _setup(url, repository)
    try:
        if moved is not None:
            async with setup.sessions() as session, session.begin():
                tiers.record(session, moved, None)
        async with setup.sessions() as session, session.begin():
            done = await baseline.ensure_baseline(
                session, datetime.now(UTC), setup.settings.baseline_dir
            )
        say(
            f"Request notebooks in PROD: {len(done.activated)} activated as version 1 (KNOTS)"
            if done.activated
            else "Request notebooks in PROD: already active"
        )
        if done.proposed:
            setup.problems.append(
                f"{len(done.proposed)} request notebooks only proposed: PROD connector "
                "versions came first"
            )
        async with setup.sessions() as session, session.begin():
            activated = await connector_activation.ensure_baseline(
                session, datetime.now(UTC), setup.content.baseline_dir
            )
        say(f"Connector definitions in PROD: {len(activated)} activated (KNOTS)")
        await setup.configuration(url)
        async with setup.bank_lint(LINT_FROM_THIS_STEP):
            await release_base(setup, cti=cti)
        for line in await setup.summary():
            say(line)
    finally:
        await close()
    for problem in setup.problems:
        sys.stderr.write(f"demo_capabilities: {problem}\n")
    return 1 if setup.problems else 0


async def release_base(setup: Setup, *, cti: bool) -> None:
    """Steps 3 and 4 and the homelab's CTI source, under the bank's lint rules."""
    registered = await setup.sync()
    say(f"Synced as admin1: {len(registered)} new versions")
    ids = await setup.flow_kind_ids()
    await setup.unit_tests(ids)
    say(f"Tested in the flow sandbox: {len(ids)} notebooks of a flow kind")
    for notebook_id in ids:
        if is_live_flow(notebook_id):
            say(f"  {notebook_id}: {await setup.release_live(notebook_id)}")
    if cti:
        say("The homelab's CTI source: the root-relative taxii-cti notebooks (AN-039)")
        owner = await principal_of(setup.sessions, OWNER_ID, Role.APPROVER)
        for stem in CTI_STEMS:
            notebook_id = f"{Capability.DETECTION.value}/{stem}"
            say(f"  {notebook_id}: {await setup.release_cti(notebook_id, owner)}")


async def run_prod(url: str, repository: Path) -> int:
    setup, close = await _setup(url, repository)
    deadline = time.monotonic() + WAIT_LIMIT
    try:
        async with setup.bank_lint(LINT_FROM_CONFIG):
            say("Silver record notebooks: admin1 deploys, admin2 promotes, admin1 enables")
            await setup.silver_records(deadline)
            say(
                "Gold: admin1 deploys and asks for the equivalence runs, admin2 promotes and "
                "switches"
            )
            await setup.gold(deadline)
        for line in await setup.summary():
            say(line)
    finally:
        await close()
    for problem in setup.problems:
        sys.stderr.write(f"demo_capabilities: {problem}\n")
    return 1 if setup.problems else 0


async def run_changes(url: str, repository: Path, *, world: bool) -> int:
    if world:
        world_url = os.environ.get("VIBESOAR_MOCK_WORLD_URL") or DEFAULT_WORLD_URL
        secrets_file = Path(
            os.environ.get("VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE") or ROOT / ADMIN_SECRETS_FILE
        )
        native = await native_world(world_url, secrets_file)
        say(f"Mock world PROD native: {', '.join(native) or 'none'}")
    setup, close = await _setup(url, repository)
    deadline = time.monotonic() + WAIT_LIMIT
    try:
        owner = await principal_of(setup.sessions, OWNER_ID, Role.APPROVER)
        async with setup.bank_lint(LINT_FROM_CONFIG):
            for change in CHANGES:
                made = commit_change(repository, change)
                say(
                    f"Committed detection/{change.stem} v2 as admin1: {made[:10]}"
                    if made is not None
                    else f"detection/{change.stem} v2 is in the repository already"
                )
                say(push("fast-forward"))
                registered = await setup.sync()
                say(f"Synced as admin1: {', '.join(registered) or 'nothing new'}")
                await setup.change(change, deadline, owner)
    finally:
        await close()
    for problem in setup.problems:
        sys.stderr.write(f"demo_capabilities: {problem}\n")
    return 1 if setup.problems else 0


def _scenario_databases_on_the_demo_server(url: str) -> None:
    """The scenario runs' scratch databases go on the demo database's own (local, guarded)
    server, which the scenario settings accept only when asked (LR-8), as for the flows
    demo. An explicit configuration wins."""
    os.environ.setdefault("VIBESOAR_SCENARIOS_SERVER_URL", url)
    os.environ.setdefault("VIBESOAR_SCENARIOS_LOCAL_SHARED_SERVER", "true")
    os.environ.setdefault("VIBESOAR_ENVIRONMENT", "local")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scripts/demo_capabilities.py", description=(__doc__ or "").splitlines()[0]
    )
    parser.add_argument("--repository", type=Path, default=ROOT / "var" / "flows-repo")
    parser.add_argument("--source", type=Path, default=ROOT / FOLDER)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--prod",
        action="store_true",
        help="on the running stack: the Silver record and Gold notebooks to PROD, the switches",
    )
    mode.add_argument(
        "--changes", action="store_true", help="on the running stack: NB-051's versions 2"
    )
    parser.add_argument(
        "--no-world", action="store_true", help="with --changes: leave the mock world as it is"
    )
    args = parser.parse_args(argv)
    repository = Path(args.repository).resolve()
    try:
        url = database_url()
        _scenario_databases_on_the_demo_server(url)
        if args.prod:
            return asyncio.run(run_prod(url, repository))
        if args.changes:
            return asyncio.run(run_changes(url, repository, world=not args.no_world))
        cti = cti_source_set()
        wanted = shipped_files(Path(args.source).resolve(), NotebookSettings().baseline_dir)
        if asyncio.run(fresh_database(url)):
            build_repository(repository)
        else:
            ensure_repository(repository)
        made = commit_content(repository, wanted)
        moved: tiers.MoveResult | None = None
        if made is not None:
            say(f"Committed capabilities/ as admin1: {made[:10]} ({len(wanted)} files)")
        else:
            say(f"capabilities/ is in the repository already: {baseline_commit(repository)[:10]}")
            moved = move_tiers(repository)
            if moved is not None and moved.commit_sha is not None:
                say(
                    f"Moved {len(moved.moves)} notebooks into their kinds' folders as knots "
                    f"(FT-012): {moved.commit_sha[:10]}"
                )
        if cti:
            made_cti = commit_cti(repository)
            say(
                f"Committed the root-relative taxii-cti notebooks as admin1: {made_cti[:10]}"
                if made_cti is not None
                else "The root-relative taxii-cti notebooks are in the repository already"
            )
        say(push("reset"))
        return asyncio.run(run_base(url, repository, moved, cti=cti))
    except SetupError as error:
        sys.stderr.write(f"demo_capabilities: {error}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
