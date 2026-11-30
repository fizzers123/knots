"""Demo setup of the configuration (CF-023, FT-093): ``config/<domain>/`` of every domain
in the flows repository, version 1 of every domain in PROD and the RBAC demo change
version 2 (C14) in TEST.

    uv run python scripts/demo_config.py [--repository var/flows-repo] [--source config]

Local development only (``make demo-config``; ``scripts/demo_reset.sh`` runs it after the
flows demo, before the stack starts). It refuses a database that libpq would not reach on
127.0.0.1, localhost or ::1 and one without the demo marker of the reset (LR-9), as
``scripts/demo_flows.py`` does. The people are the ones of ADR 0017's decisions: the
author ``admin1``, the owner ``sbrunner`` (an ``approver`` in ``ciso-office``), the
promoter ``admin2``; ``pfrei`` (SOC lead, Insider Risk) gains ``need-to-know:hr``.

1. **Repository.** Two commits by ``admin1 <admin1@privatbank.example>`` with fixed
   dates on top of the demo flows repository (``--repository``, built by
   ``demo_flows.py``; created empty with its marker when missing):

   - ``config/rbac/*.yaml``, the shipped baseline byte for byte (``--source`` must hold
     exactly it, or nothing is committed), with ``config/README.md``. ADR 0017 section 4,
     step 4: version 1 in git, so the first change has a parent to diff against;
   - ``config/rbac/tests/*.yaml``, the bank's access suite, and the demo change C14:
     ``needToKnow.hr.grantedToTeams: [insider-risk]``.

   Then one commit per other domain (FT-093), in ``ConfigDomainId`` order: ``sla``,
   ``compliance``, ``connectors``, ``detection``, ``response``, ``privacy`` (AN-012),
   ``insider`` (AN-021), ``lint`` (AN-074), each
   ``config/<domain>/*.yaml``, the shipped baseline byte for byte (``--source`` must hold
   exactly it). Exactly the files of version 1, so a sync lists each as the domain's
   ``baselineCommits`` and registers no version: the domain stays at version 1, and its
   first change has a parent to diff against. The bank's suites of those domains
   (``config/<domain>/tests/``) stay in the checkout: committing them would be a change
   (a version 2), which goes through the life cycle like any other.

   The same flows repository gives the same commit SHAs.
2. **Version 1 in PROD.** The baseline activation of the first start
   (``vibesoar_api.config.activation.ensure_baseline``, actor KNOTS,
   ``config.baseline_activated``) of every domain, unless a version runs in PROD already.
   The reset runs this before the API starts; the API's own start hook then finds the
   activations.
3. **Sync** as ``admin1``: the RBAC change registers as a version, validated against the
   schema, the guardrail sweep and its access suite. Every other domain is synced too,
   and must register nothing (its commit is version 1 in git).
4. **TEST** as ``admin1``: deploy-test with the justification of the change (C7, BD-001:
   the bank's change management is outside KNOTS, so no work item is raised or read; a
   platform admin reads none anyway). Its shadow evaluation starts
   against PROD (the loaders of the API and the worker count it once they run) and the
   impact report is computed from the directory cache (people's groups arrive with their
   sign-in, so CF-040 computes it again before the owner approval).

5. **Demo version 2 of ``compliance``, ``connectors`` and ``detection``** (AN-011, ADR 0028
   PD5; AN-032, ADR 0030): a commit of each on top of its version 1
   (``config/<domain>/demo-v2/``: the privacy regimes ``fadp-art24``, ``gdpr-art33`` and
   ``gdpr-art34`` with their suite ``tests/privacy-clocks.yaml``, committed with the
   bank's other compliance suites of ``config/compliance/tests/``; the ``taxii-cti``
   instance ``cti-mock``; ``cti.yaml`` with the CTI rule on), synced and deployed to TEST
   by ``admin1`` with its justification, approved by the owner (``sbrunner``, an
   ``approver`` of ``ciso-office``, for ``compliance`` and ``connectors``;
   ``kzimmermann``, a ``soc_lead`` of ``soc-leads``, for ``detection``) and promoted by
   ``admin2`` once the gate allows it. ``compliance`` and ``connectors`` have no shadow
   evaluation and are promoted in the reset; ``detection``'s shadow window
   (ADR 0017: 24 hours and 1000 decisions) keeps it approved in TEST until ``admin2``
   promotes it after the window. The owners' teams are the demo realm's
   (``infra/keycloak/import/vibesoar-realm.json``): a person signs in to get them, and the
   reset signs in nobody.

   **Demo version 3 of ``compliance``** (AN-051): ``config/compliance/demo-v3/``, demo
   version 2's ``fadp-art24`` and ``gdpr-art34`` with ``satisfiedByNotice`` on their
   data-subject clocks, committed on top of demo version 2 and staged the same way: deployed
   to TEST by ``admin1`` with its justification, approved by ``sbrunner`` bound to the
   hashes, promoted by ``admin2``. Never a direct write: demo version 2 stays as it was
   promoted, and the regime data, not code, says which clocks a notice meets.

6. **The homelab's CTI source** (AN-039, only with ``KNOTS_CTI_TAXII_URL``,
   ``KNOTS_CTI_READ_COLLECTION`` and ``KNOTS_CTI_INSTANCE_ID`` in the environment: ``make
   homelab-reset`` reads them from ``infra/homelab/.env.homelab``, which ``make
   homelab-init`` checked): demo version 2 of ``connectors`` is generated from the shipped
   one with the ``taxii-cti`` block replaced by the external instance (its API root as the
   endpoint URL, ``instanceId``, ``readCollections``, ``advisoryCollections``,
   ``defaultClassification: confidential``, the reference ``taxii-cti/<instance id>/api-token``)
   and the ``taxii-cti-publish`` block removed (no sightings to an external server); every
   other block and document is the shipped one byte for byte. It is compiled with the
   domain's guardrails before it is committed, and staged as above (owner ``sbrunner``,
   promoter ``admin2``), right after the reset's step ``capabilities`` committed the
   root-relative notebooks. Unset: nothing of this runs, and the commits, versions and
   promotions are the ones above.
7. **The breach rules, rbac demo version 3** (AN-015, ADR 0028 PD7; not in the reset):
   ``--breach-rules`` commits ``config/rbac/next/`` (the analyst version: version 1, C14,
   the DPO teams' breach rules of AN-010 and the insider rules of AN-020, which AN-026
   merged into it) over ``config/rbac/`` with its access suites, syncs and deploys it
   to TEST as ``admin1``, once PROD runs a version with C14. Only one version is in TEST at
   a time and C14 waits there for its live approval, so this comes after C14. The owner
   approval by ``sbrunner`` and the promotion by ``admin2`` follow its own shadow window,
   live, in the web app (``e2e/src/breachRules.ts``): at least 2 h after a reset on the
   e2e stack (1 h per window), 48 h on a host with 24-hour windows.
8. **The breach stories** (AN-015, ADR 0028 PD9; not in the reset): ``--breach-stories``
   plays ``vibesoar_db.seed.demo.breaches.LIVE_STORIES`` once the breach rules run in PROD:
   the breaches of SEC-INC-48213 and SEC-INC-48226, each step as the person the story
   names, through the API's service layer under the PROD version of every domain.

It stops there for RBAC: the owner approval by ``sbrunner`` and the promotion by ``admin2``
happen live in the demo (CF-040). The run fails (exit 1) unless every domain runs a version in
PROD at the end (FT-093: the demo reset ends with every domain active at its demo
version, version 1 for every domain but RBAC, whose demo version 2 waits in TEST).
Every step goes through the service layer of the API with an explicit principal built
from the seeded user (eligible roles, the default active one), as a request would; the
policy and the database triggers check each step. Reports name ids, versions, hashes and
reason codes only.

Idempotent: known commits are not committed or registered again, and a version in TEST
is left as it is.
"""

import argparse
import asyncio
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final
from uuid import UUID

from knots.repository import ContentRepository
from sqlalchemy import Connection, event, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session, SessionTransaction

from vibesoar_api.authz import apply_row_security
from vibesoar_api.breaches import records
from vibesoar_api.breaches import service as breach_service
from vibesoar_api.breaches.records import Breach, draft_row, load_breach, notice_row
from vibesoar_api.compliance import service as compliance_service
from vibesoar_api.compliance.catalog import get_catalog
from vibesoar_api.config import activation, service, store
from vibesoar_api.config.settings import ConfigApiSettings, open_content
from vibesoar_api.entities.visibility import ClassificationVisibility
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import bind_policy_version, unbind_policy_version
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import mutations as ticket_mutations
from vibesoar_api.tickets import service as tickets_service
from vibesoar_compliance.privacy.active import active_privacy
from vibesoar_compliance.privacy.compiled import CompiledPrivacy
from vibesoar_contracts.breaches import (
    BreachAssessmentUpdate,
    BreachCreate,
    BreachDecision,
    BreachDraftCreate,
    BreachNoticeCreate,
    BreachNoticeSent,
    BreachSignOffRequest,
    NoticeChannel,
    ProcessorReport,
)
from vibesoar_contracts.compliance import AssessmentDecision, SubmissionCreate
from vibesoar_contracts.config import (
    CODE_POLICY_VERSION,
    ConfigDeploy,
    ConfigDomain,
    ConfigDomainId,
    ConfigOwnerApprove,
    ConfigPromote,
    ConfigPromotionGate,
    ConfigVersionRef,
    ConfigVersionStatus,
    RestorePrevious,
)
from vibesoar_contracts.connector_content import ConnectorVersionStatus
from vibesoar_contracts.enums import (
    ApprovalDecision,
    AssessmentStatus,
    Classification,
    Role,
    TicketType,
)
from vibesoar_contracts.tickets import AssignRequest, TransitionRequest
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import APP_ROLE
from vibesoar_db.seed.demo import breaches
from vibesoar_db.settings import DbSettings
from vibesoar_demo_stories.live.adapters import NotLocalError, require_demo_database
from vibesoar_policy.config.compiler import baseline_documents
from vibesoar_policy.config.connectors.compiler import compile_connectors
from vibesoar_policy.config.connectors.guardrails import url_refusal
from vibesoar_policy.config.domains import spec_for
from vibesoar_policy.config.refusals import ConfigRefusedError
from vibesoar_policy.engine import ticket_type_enabled
from vibesoar_policy.policy_set import ALWAYS_ACTIVE

ROOT: Final = Path(__file__).resolve().parents[1]
FLOWS_MARKER: Final = "knots-demo-flows"
"""The marker of ``scripts/demo_flows.py``: a repository it may replace."""
DOMAIN: Final = ConfigDomainId.RBAC
FOLDER: Final = "config/rbac"
TESTS: Final = "tests"
README: Final = "config/README.md"
AUTHOR: Final = ("Platform Admin", "admin1@privatbank.example")
AUTHOR_ID: Final = "admin1"
NOTE: Final = "Demo setup (make demo-config)"
BASELINE_AT: Final = datetime.fromisoformat("2026-10-30T09:00:00+01:00")
CHANGE_AT: Final = datetime.fromisoformat("2026-11-02T10:15:00+01:00")
BASELINE_MESSAGE: Final = "config/rbac: the shipped access rules (version 1)"
CHANGE_MESSAGE: Final = "config/rbac: the bank's access suite; HR need-to-know for Insider Risk"
OTHER_DOMAINS: Final = tuple(d for d in ConfigDomainId if d is not DOMAIN)
"""Every domain but RBAC, committed as its shipped baseline (FT-093)."""
REALM: Final = ROOT / "infra" / "keycloak" / "import" / "vibesoar-realm.json"
V2_AT: Final = datetime.fromisoformat("2026-11-16T10:00:00+01:00")
V2_FOLDER: Final = "demo-v2"
V3_AT: Final = datetime.fromisoformat("2026-11-21T10:00:00+01:00")
V3_FOLDER: Final = "demo-v3"
V3_DOMAIN: Final = ConfigDomainId.COMPLIANCE
"""Demo version 3 (AN-051) changes ``compliance`` only."""
PROMOTER_ID: Final = "admin2"
BREACH_FOLDER: Final = "next"
"""``config/rbac/next/``: the analyst version, AN-010's breach rules and AN-020's insider
rules in one (AN-026)."""
BREACH_AT: Final = datetime.fromisoformat("2026-11-18T10:00:00+01:00")
BREACH_MESSAGE: Final = (
    "config/rbac: the DPO teams work their breaches, Insider Risk its cases, HR and Legal "
    "their steps (demo version 3)"
)
BREACH_JUSTIFICATION: Final = (
    "Personal-data breaches (ADR 0028 PD7, AN-010): the DPO teams dpo-ch and dpo-eu work the "
    "breaches of their controller and decide only their group steps (groupBoundApprovers); "
    "auditors read the register. Insider risk cases and legal holds (ADR 0029, AN-020): "
    "Insider Risk works its cases with the topic insider, HR (hr-er) and Legal (legal) decide "
    "only their reveal, collection, extension and hold steps, auditors read the cases "
    "pseudonymised and every hold. Requested by the DPOs and Insider Risk; owner approval by "
    "the CISO office."
)
"""Why admin1 deploys the analyst rules (breaches and insider cases) to TEST (C7)."""
WAITING_FOR_C14: Final = 3
"""Exit code of ``--breach-rules`` while PROD does not run C14 yet (nothing committed)."""


@dataclass(frozen=True)
class DemoChange:
    """Demo version 2 of one domain (AN-032): what it adds and who approves it."""

    message: str
    justification: str
    owner: str
    owner_role: Role
    note: str


V2_CHANGES: Final[dict[ConfigDomainId, DemoChange]] = {
    ConfigDomainId.COMPLIANCE: DemoChange(
        message="config/compliance: the data-protection regimes FADP Art. 24, GDPR Art. 33 "
        "and 34 (demo version 2)",
        justification=(
            "Personal-data breaches get their reporting clocks (ADR 0028 PD5, AN-011): the "
            "FDPIC report and the information of data subjects as bank targets, the GDPR "
            "Art. 33 notification as the legal 72 hours, the Art. 34 communication as a "
            "target, each validated: false. Requested by the DPOs; owner approval by the "
            "CISO office."
        ),
        owner="sbrunner",
        owner_role=Role.APPROVER,
        note="the CISO office agrees: three regimes for data_breach only, version 1 unchanged",
    ),
    ConfigDomainId.CONNECTORS: DemoChange(
        message="config/connectors: the taxii-cti instance cti-mock (demo version 2)",
        justification=(
            "Detection reads the fictional national CERT's TAXII 2.1 collection: the taxii-cti "
            "instance cti-mock on the mock world, the reader's secret reference only (ADR 0030 "
            "CT1, AN-032). Requested by the SOC leads; owner approval by the CISO office."
        ),
        owner="sbrunner",
        owner_role=Role.APPROVER,
        note="the CISO office agrees: one read-only CTI source, a reference, no secret",
    ),
    ConfigDomainId.DETECTION: DemoChange(
        message="config/detection: cti.yaml, the CTI rule vs-cti-0001 on (demo version 2)",
        justification=(
            "KNOTS Simple Detection raises an alert on traffic or DNS to an active CTI "
            "indicator (vs-cti-0001, ADR 0030 CT3); the TLP floors in code stay, AMBER out "
            "(AN-032). Requested and approved by the SOC leads."
        ),
        owner="kzimmermann",
        owner_role=Role.SOC_LEAD,
        note="the SOC leads agree: an alert, never a block; the floors stay in code",
    ),
}
"""The demo changes, in ``ConfigDomainId`` order: AN-011's ``compliance``, AN-032's
``connectors`` and ``detection``. The issues after them add their own (AN-012, AN-015)."""
V3_CHANGE: Final = DemoChange(
    message="config/compliance: a sent notice meets the data-subject clocks of FADP Art. 24 "
    "and GDPR Art. 34 (demo version 3)",
    justification=(
        "The regime data says which clocks a breach notice meets (AN-051, NFR-13): "
        "satisfiedByNotice on the FADP Art. 24 subjects rule and the GDPR Art. 34 "
        "communication, both bank targets, instead of a list in code; every other rule and "
        "version 1 unchanged. Requested by the DPOs; owner approval by the CISO office."
    ),
    owner="sbrunner",
    owner_role=Role.APPROVER,
    note="the CISO office agrees: two data-subject clocks met by a sent notice, nothing else",
)
"""Demo version 3 of ``compliance``: staged after demo version 2, through the same steps."""
DOMAIN_NAMES: Final = {
    ConfigDomainId.SLA: "the shipped SLA policies",
    ConfigDomainId.COMPLIANCE: "the shipped reporting regimes and control frameworks",
    ConfigDomainId.CONNECTORS: "the shipped connector instances and step providers",
    ConfigDomainId.DETECTION: "the shipped suppression guardrails and standing rules",
    ConfigDomainId.RESPONSE: "the shipped playbook configuration",
    ConfigDomainId.PRIVACY: "the shipped breach controllers, risk method and notice templates",
    ConfigDomainId.INSIDER: "the shipped insider case guardrails",
    ConfigDomainId.LINT: "the shipped example lint rules of the bank",
}
HR_BEFORE: Final = (
    "    grantedToTeams: [] # today nobody holds it;"
    " the demo change v2 proposes insider-risk (C14)\n"
)
HR_AFTER: Final = (
    "    grantedToTeams: [insider-risk] # C14: Insider Risk reads HR context, owner-approved\n"
)
JUSTIFICATION: Final = (
    "Insider Risk needs the HR context of a user (uebaHr) unmasked to work its cases: "
    "needToKnow.hr.grantedToTeams [insider-risk] (ADR 0017, decision C14). "
    "Requested by pfrei (SOC lead, Insider Risk); owner approval by the CISO office."
)
"""Why admin1 deploys version 2 to TEST (C7): plain text, never a work item (BD-001)."""


class SetupError(Exception):
    """The demo setup cannot go on; the message says why (never a secret)."""


CTI_ENV: Final = ("KNOTS_CTI_TAXII_URL", "KNOTS_CTI_READ_COLLECTION", "KNOTS_CTI_INSTANCE_ID")
"""The three settings of ``make homelab-init`` this script reads (the token file is the
homelab reset's alone: this script never reads a secret)."""
CTI_COLLECTION: Final = re.compile(r"^[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,127}$")
CTI_INSTANCE_ID: Final = re.compile(r"^(?=.{3,40}$)[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
CTI_MOCK_INSTANCE: Final = "cti-mock"
CTI_BLOCK: Final = "taxii-cti"
CTI_PUBLISH_BLOCK: Final = "taxii-cti-publish"
_BLOCK_START: Final = re.compile(r"^  ([a-z][a-z0-9_-]*):")
CTI_NOTEBOOKS: Final = {
    "detection--bronze-taxii-cti": "bronze/bronze-taxii-cti.ipynb",
    "detection--bronze-taxii-cti-requests": "bronze/bronze-taxii-cti-requests.ipynb",
}
"""The root-relative notebooks (``content-versions/detection-taxii-cti-any-root/``) that
must run in PROD before the external instance is promoted: version 1's paths at the
external server's URL would only be refused there."""
CTI_VERSION_DIR: Final = ROOT / "content-versions" / "detection-taxii-cti-any-root"


@dataclass(frozen=True)
class CtiSource:
    """An external TAXII 2.1 server for ``taxii-cti`` (``make homelab-init`` checked it)."""

    url: str
    """The API root as configured, ``https://<name>:<port>/<api root>/``."""
    collection: str
    instance_id: str

    @property
    def endpoint(self) -> str:
        """The instance's endpoint URL: the API root without its closing slash."""
        return self.url.rstrip("/")

    @property
    def host(self) -> str:
        return self.url.removeprefix("https://").split("/", 1)[0].split(":", 1)[0]

    @property
    def reference(self) -> str:
        """The reader's secret reference; never the mock world's ``taxii-cti/api-token``."""
        return f"taxii-cti/{self.instance_id}/api-token"


def cti_source(environ: Mapping[str, str] | None = None) -> CtiSource | None:
    """The CTI source of the environment, ``None`` when none of the three settings is set
    (the local demo, the e2e stacks). A partial or invalid set refuses the setup."""
    found = os.environ if environ is None else environ
    given = {key: found.get(key, "").strip() for key in CTI_ENV}
    if not any(given.values()):
        return None
    missing = [key for key, value in given.items() if not value]
    if missing:
        raise SetupError(f"the CTI source is incomplete: {', '.join(missing)} missing")
    url, collection, instance_id = (given[key] for key in CTI_ENV)
    path = url.removeprefix("https://").partition("/")[2]
    if url_refusal(url) is not None or not url.endswith("/") or not path.strip("/"):
        raise SetupError("KNOTS_CTI_TAXII_URL must be https://<name>:<port>/<api root>/")
    source = CtiSource(url, collection, instance_id)
    if "." not in source.host:
        raise SetupError("KNOTS_CTI_TAXII_URL must name a DNS name with a dot")
    if not CTI_COLLECTION.fullmatch(collection) or set(collection) <= {"."}:
        raise SetupError("KNOTS_CTI_READ_COLLECTION must be one plain path segment")
    if not CTI_INSTANCE_ID.fullmatch(instance_id) or instance_id == CTI_MOCK_INSTANCE:
        raise SetupError("KNOTS_CTI_INSTANCE_ID must be a lower-case slug, not cti-mock")
    return source


def _blocks(text: str) -> tuple[str, list[tuple[str, str]]]:
    """``instances.yaml`` as its head (up to ``instances:``) and its instance blocks, each
    from its ``  <id>:`` line to the next one, byte for byte."""
    head, marker, rest = text.partition("\ninstances:\n")
    if not marker:
        raise SetupError("demo version 2 of connectors has no instances")
    blocks: list[tuple[str, str]] = []
    for line in rest.splitlines(keepends=True):
        start = _BLOCK_START.match(line)
        if start is not None:
            blocks.append((start.group(1), line))
        elif blocks:
            name, body = blocks[-1]
            blocks[-1] = (name, body + line)
        else:
            raise SetupError("demo version 2 of connectors: a line before the first instance")
    return head + marker, blocks


def external_block(cti: CtiSource) -> str:
    """The ``taxii-cti`` instance of the external server: no publish collection (sightings
    to an external server are AN-038's follow-up), the reader's own reference."""
    return (
        f"  {CTI_BLOCK}: # the homelab's CTI source (AN-039): an external TAXII 2.1 server\n"
        f'    endpoint: {{ url: "{cti.endpoint}" }} # its API root\n'
        "    tenant: prod\n"
        f"    secrets: {{ api-token: {cti.reference} }} # its reader (Bearer), never the mock's\n"
        "    attributes:\n"
        f"      instanceId: {cti.instance_id} # names the instance in Silver, the graph and "
        "the advisories\n"
        f"      readCollections: {cti.collection} # direction read\n"
        f"      advisoryCollections: {cti.collection} # its reports are advisories (CT5)\n"
        "      defaultClassification: confidential # an object without a TLP marking (CT4)\n"
    )


def external_instances(shipped: str, cti: CtiSource) -> str:
    """Demo version 2's ``instances.yaml`` with the ``taxii-cti`` block replaced by the
    external instance and the ``taxii-cti-publish`` block removed; the head and every other
    block stay byte for byte."""
    head, blocks = _blocks(shipped)
    names = [name for name, _ in blocks]
    if CTI_BLOCK not in names or CTI_PUBLISH_BLOCK not in names:
        raise SetupError("demo version 2 of connectors lacks taxii-cti or taxii-cti-publish")
    out = [head]
    for name, body in blocks:
        if name == CTI_BLOCK:
            out.append(external_block(cti))
        elif name != CTI_PUBLISH_BLOCK:
            out.append(body)
    return "".join(out)


def check_connectors(documents: Mapping[str, bytes]) -> None:
    """The documents compile with every guardrail of the domain (CON1 to CON4), or nothing
    is committed; the refusal names paths and reason codes, never a value."""
    try:
        compile_connectors(documents)
    except ConfigRefusedError as error:
        found = ", ".join(f"{r.path}: {r.reason.value}" for r in error.refusals[:10])
        raise SetupError(f"the external taxii-cti instance is refused ({found})") from None


def cti_change(cti: CtiSource) -> DemoChange:
    return DemoChange(
        message=(
            f"config/connectors: the taxii-cti instance {cti.instance_id} at {cti.host} "
            "(demo version 2, the homelab's CTI source)"
        ),
        justification=(
            f"Detection reads the bank's own TAXII 2.1 server: the taxii-cti instance "
            f"{cti.instance_id} at {cti.host}, one read collection, the reader's secret "
            "reference only, no sightings published (ADR 0030 CT1, AN-038, AN-039). "
            "Requested by the SOC leads; owner approval by the CISO office."
        ),
        owner="sbrunner",
        owner_role=Role.APPROVER,
        note="the CISO office agrees: one read-only CTI source on the allowlist, a reference",
    )


def v2_changes(cti: CtiSource | None = None) -> dict[ConfigDomainId, DemoChange]:
    """The demo changes: :data:`V2_CHANGES` itself without a CTI source."""
    if cti is None:
        return V2_CHANGES
    return {**V2_CHANGES, ConfigDomainId.CONNECTORS: cti_change(cti)}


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
        text=True,
        env=env,
        check=False,
    )
    if check and done.returncode != 0:
        raise SetupError(f"git {args[0]} failed in {repo}: {done.stderr.strip()[:300]}")
    return done.stdout.strip() if done.returncode == 0 else ""


def check_source(source: Path) -> tuple[dict[str, bytes], dict[str, bytes]]:
    """The documents and the access suite of ``<source>/rbac``. The documents must be the
    shipped baseline byte for byte (``vibesoar_policy.config.baseline``)."""
    folder = source / "rbac"
    shipped = baseline_documents()
    documents = {p.stem: p.read_bytes() for p in sorted(folder.glob("*.yaml"))}
    if documents != dict(shipped):
        differ = sorted(set(documents) ^ set(shipped)) or sorted(
            n for n in documents if documents[n] != shipped[n]
        )
        raise SetupError(
            f"{folder} is not the shipped baseline ({', '.join(differ)}); nothing committed"
        )
    suites = {p.name: p.read_bytes() for p in sorted((folder / TESTS).glob("*.yaml"))}
    if not suites:
        raise SetupError(f"{folder / TESTS} has no access suite")
    if HR_BEFORE.encode() not in shipped["attributes"]:
        raise SetupError("the baseline's need-to-know line changed; update the demo change")
    return documents, suites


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
        "created by scripts/demo_config.py\n", encoding="utf-8"
    )


def _at_head(repo: Path, path: str) -> str | None:
    if not _git(repo, "rev-parse", "--verify", "-q", "HEAD", check=False):
        return None
    shown = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo), "show", f"HEAD:{path}"],  # noqa: S607 - git from PATH
        capture_output=True,
        text=True,
        check=False,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_NOSYSTEM": "1"},
    )
    return shown.stdout if shown.returncode == 0 else None


def domain_message(domain: ConfigDomainId) -> str:
    return f"config/{domain.value}: {DOMAIN_NAMES[domain]} (version 1)"


def check_domain_source(source: Path, domain: ConfigDomainId) -> dict[str, bytes]:
    """The documents of ``<source>/<domain>``: the shipped baseline byte for byte."""
    folder = source / domain.value
    shipped = dict(spec_for(domain).baseline_documents())
    documents = {p.stem: p.read_bytes() for p in sorted(folder.glob("*.yaml"))}
    if documents != shipped:
        differ = sorted(set(documents) ^ set(shipped)) or sorted(
            n for n in documents if documents[n] != shipped[n]
        )
        raise SetupError(
            f"{folder} is not the shipped baseline ({', '.join(differ)}); nothing committed"
        )
    return documents


@dataclass(frozen=True)
class Commits:
    baseline: str | None
    """The baseline commit made now, or None when the repository had it."""
    change: str | None
    """The change commit made now, or None when the repository had it."""
    head: str
    domains: dict[ConfigDomainId, str] = field(default_factory=dict)
    """The baseline commit of every other domain made now (FT-093)."""
    changes: dict[ConfigDomainId, str] = field(default_factory=dict)
    """The demo version 2 commit of each domain of ``V2_CHANGES`` made now (AN-032)."""
    v3: str | None = None
    """The demo version 3 commit of ``compliance`` made now (AN-051), or None."""


def commit_domains(repo: Path, source: Path) -> dict[ConfigDomainId, str]:
    """One commit per other domain, only when the repository has no ``config/<domain>``
    yet. A folder that is there with other files is left alone (changed by hand)."""
    sources = {d: check_domain_source(source, d) for d in OTHER_DOMAINS}
    made: dict[ConfigDomainId, str] = {}
    for domain, documents in sources.items():
        folder = f"config/{domain.value}"
        if _git(repo, "rev-parse", "--verify", "-q", "HEAD", check=False) and _git(
            repo, "ls-tree", "--name-only", "HEAD", f"{folder}/", check=False
        ):
            continue
        (repo / folder).mkdir(parents=True, exist_ok=True)
        for name, data in documents.items():
            (repo / folder / f"{name}.yaml").write_bytes(data)
        _git(repo, "add", "--", folder)
        _git(repo, "commit", "-q", "-m", domain_message(domain), when=BASELINE_AT)
        made[domain] = _git(repo, "rev-parse", "HEAD")
    return made


def v2_documents(
    source: Path, domain: ConfigDomainId, cti: CtiSource | None = None
) -> dict[str, bytes]:
    """Demo version 2 of ``domain``: version 1 with ``<source>/<domain>/demo-v2/*.yaml``
    over it (a document there replaces version 1's or is added). With a CTI source,
    ``connectors``' instances are :func:`external_instances` of the shipped ones."""
    documents = check_domain_source(source, domain)
    folder = source / domain.value / V2_FOLDER
    changed = {p.stem: p.read_bytes() for p in sorted(folder.glob("*.yaml"))}
    if not changed:
        raise SetupError(f"{folder} holds no demo version 2")
    if cti is not None and domain is ConfigDomainId.CONNECTORS:
        shipped = changed["instances"].decode("utf-8")
        changed["instances"] = external_instances(shipped, cti).encode("utf-8")
        check_connectors({**documents, **changed})
    return {**documents, **changed}


def v2_suites(source: Path, domain: ConfigDomainId) -> dict[str, bytes]:
    """The suites demo version 2 of ``domain`` commits, by file name: none unless
    ``<source>/<domain>/demo-v2/tests/`` holds some (AN-011's ``compliance``); then the
    bank's suites of ``<source>/<domain>/tests/`` with those over them, so the version
    carries its whole suite."""
    added = {
        p.name: p.read_bytes()
        for p in sorted((source / domain.value / V2_FOLDER / TESTS).glob("*.yaml"))
    }
    if not added:
        return {}
    shipped = {
        p.name: p.read_bytes() for p in sorted((source / domain.value / TESTS).glob("*.yaml"))
    }
    return {**shipped, **added}


def commit_v2(repo: Path, source: Path, cti: CtiSource | None = None) -> dict[ConfigDomainId, str]:
    """The demo version 2 commit of each domain of :data:`V2_CHANGES`, only while the
    repository holds its version 1 (a folder changed by hand is left alone), with the
    suites of :func:`v2_suites`. With a CTI source, ``connectors`` is its variant."""
    made: dict[ConfigDomainId, str] = {}
    for domain, change in v2_changes(cti).items():
        folder = f"config/{domain.value}"
        version_1 = check_domain_source(source, domain)
        version_2 = v2_documents(source, domain, cti)
        held = {name: _at_head(repo, f"{folder}/{name}.yaml") for name in version_2}
        committed_before = all(held[n] == version_2[n].decode() for n in version_2)
        if committed_before:
            continue
        changed_by_hand = any(
            held[n] != (version_1[n].decode() if n in version_1 else None) for n in held
        )
        if changed_by_hand:
            continue
        for name, data in version_2.items():
            (repo / folder / f"{name}.yaml").write_bytes(data)
        suites = v2_suites(source, domain)
        if suites:
            (repo / folder / TESTS).mkdir(parents=True, exist_ok=True)
        for name, data in suites.items():
            (repo / folder / TESTS / name).write_bytes(data)
        _git(repo, "add", "--", folder)
        _git(repo, "commit", "-q", "-m", change.message, when=V2_AT)
        made[domain] = _git(repo, "rev-parse", "HEAD")
    return made


def v2_commit(repo: Path, domain: ConfigDomainId, cti: CtiSource | None = None) -> str | None:
    """The newest commit with the domain's demo version 2 message."""
    found = _git(
        repo,
        "log",
        "-1",
        "--format=%H",
        "--fixed-strings",
        f"--grep={v2_changes(cti)[domain].message}",
        "--",
        f"config/{domain.value}",
        check=False,
    )
    return found or None


def v3_documents(source: Path) -> dict[str, bytes]:
    """Demo version 3 of ``compliance`` (AN-051): demo version 2 with
    ``<source>/compliance/demo-v3/*.yaml`` over it."""
    folder = source / V3_DOMAIN.value / V3_FOLDER
    changed = {p.stem: p.read_bytes() for p in sorted(folder.glob("*.yaml"))}
    if not changed:
        raise SetupError(f"{folder} holds no demo version 3")
    return {**v2_documents(source, V3_DOMAIN), **changed}


def commit_v3(repo: Path, source: Path) -> str | None:
    """The demo version 3 commit of ``compliance``, only while the repository holds demo
    version 2 (a folder changed by hand, or still at version 1, is left alone). Its suites
    are demo version 2's, already committed. Nothing before demo version 2 exists (a
    repository of before AN-011)."""
    if V3_DOMAIN not in V2_CHANGES:
        return None
    folder = f"config/{V3_DOMAIN.value}"
    version_2 = v2_documents(source, V3_DOMAIN)
    version_3 = v3_documents(source)
    held = {name: _at_head(repo, f"{folder}/{name}.yaml") for name in version_3}
    committed_before = all(held[n] == version_3[n].decode() for n in version_3)
    if committed_before:
        return None
    neither_version_2_nor_3 = any(
        held[n] != (version_2[n].decode() if n in version_2 else None) for n in held
    )
    if neither_version_2_nor_3:
        return None
    for name, data in version_3.items():
        (repo / folder / f"{name}.yaml").write_bytes(data)
    _git(repo, "add", "--", folder)
    _git(repo, "commit", "-q", "-m", V3_CHANGE.message, when=V3_AT)
    return _git(repo, "rev-parse", "HEAD")


def v3_commit(repo: Path) -> str | None:
    """The newest commit with the demo version 3 message."""
    found = _git(
        repo,
        "log",
        "-1",
        "--format=%H",
        "--fixed-strings",
        f"--grep={V3_CHANGE.message}",
        "--",
        f"config/{V3_DOMAIN.value}",
        check=False,
    )
    return found or None


def realm_groups(user_id: str, realm: Path = REALM) -> frozenset[str]:
    """The user's teams as the demo realm names them (what a sign-in would bring)."""
    try:
        data = json.loads(realm.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return frozenset()
    for user in data.get("users", []) if isinstance(data, dict) else []:
        if isinstance(user, dict) and user.get("username") == user_id:
            groups = user.get("groups", [])
            return frozenset(str(g).strip("/") for g in groups if isinstance(g, str))
    return frozenset()


def commit_content(repo: Path, source: Path, cti: CtiSource | None = None) -> Commits:
    """The demo commits, each only when the repository does not have it yet: the RBAC
    baseline and its change, then every other domain's baseline. Every domain's source is
    checked first: nothing is committed unless every one is valid."""
    documents, suites = check_source(source)
    for domain in OTHER_DOMAINS:
        check_domain_source(source, domain)
    folder = repo / FOLDER
    made_baseline: str | None = None
    made_change: str | None = None
    attributes = _at_head(repo, f"{FOLDER}/attributes.yaml")
    if attributes is None:
        folder.mkdir(parents=True, exist_ok=True)
        for name, data in documents.items():
            (folder / f"{name}.yaml").write_bytes(data)
        if (source / "README.md").is_file():
            shutil.copyfile(source / "README.md", repo / README)
        _git(repo, "add", "--", FOLDER, *([README] if (repo / README).exists() else []))
        _git(repo, "commit", "-q", "-m", BASELINE_MESSAGE, when=BASELINE_AT)
        made_baseline = _git(repo, "rev-parse", "HEAD")
        attributes = documents["attributes"].decode()
    if HR_BEFORE in attributes:
        (folder / TESTS).mkdir(parents=True, exist_ok=True)
        for name, data in suites.items():
            (folder / TESTS / name).write_bytes(data)
        (folder / "attributes.yaml").write_text(
            attributes.replace(HR_BEFORE, HR_AFTER, 1), encoding="utf-8"
        )
        _git(repo, "add", "--", FOLDER)
        _git(repo, "commit", "-q", "-m", CHANGE_MESSAGE, when=CHANGE_AT)
        made_change = _git(repo, "rev-parse", "HEAD")
    elif HR_AFTER not in attributes:
        raise SetupError(f"{FOLDER} in {repo} was changed by hand; not committing on top of it")
    domains = commit_domains(repo, source)
    changes = commit_v2(repo, source, cti)
    v3 = commit_v3(repo, source)
    head = _git(repo, "rev-parse", "HEAD")
    return Commits(made_baseline, made_change, head, domains, changes, v3)


def change_commit(repo: Path) -> str:
    """The newest commit that made the demo change (the C14 line)."""
    found = _git(repo, "log", "-1", "--format=%H", "-S", HR_AFTER.strip(), "--", FOLDER)
    if not found:
        raise SetupError("the repository has no commit with the demo change")
    return found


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
        group_ids=(frozenset(user.group_ids or ()) if user is not None else frozenset())
        | realm_groups(user_id),
        session_id="demo-setup",
        max_classification=Classification.INTERNAL,
    )


@dataclass
class Setup:
    engine: AsyncEngine
    sessions: async_sessionmaker[AsyncSession]
    flows: FlowApiSettings
    settings: ConfigApiSettings
    author: Principal
    problems: list[str]

    async def as_user[T](
        self, principal: Principal, step: Callable[[AsyncSession], Awaitable[T]]
    ) -> T:
        """One transaction as ``principal``, row level security applied as for a request,
        with the RBAC version PROD runs bound as a request binds it, so every record of the
        step names the rules in force (``policyVersion``, G10)."""
        async with self.sessions() as session, session.begin():
            await apply_row_security(session, principal)
            prod = await store.prod_row(session, DOMAIN)
            token = bind_policy_version(
                CODE_POLICY_VERSION if prod is None else f"{DOMAIN.value}:{prod.version}"
            )
            try:
                return await step(session)
            finally:
                unbind_policy_version(token)

    async def baseline(self) -> list[ConfigDomainId]:
        """Version 1 of every domain in PROD, as the API's first start does: the domains
        activated now (a held domain is not; the summary at the end names it)."""
        async with self.sessions() as session, session.begin():
            return await activation.ensure_baseline(session, datetime.now(UTC))

    async def sync(self, domain: ConfigDomainId = DOMAIN) -> list[str]:
        repository = open_content(self.flows)
        result = await self.as_user(
            self.author,
            lambda s: service.sync(
                s, self.author, repository, self.flows, self.settings, domain, datetime.now(UTC)
            ),
        )
        return [f"v{r.version} {r.status.value}" for r in result.registered]

    async def version_of(
        self, commit: str, domain: ConfigDomainId = DOMAIN
    ) -> db.ConfigVersion | None:
        async with self.sessions() as session, session.begin():
            return await session.scalar(
                select(db.ConfigVersion).where(
                    db.ConfigVersion.domain == domain, db.ConfigVersion.commit_sha == commit
                )
            )

    async def deploy(
        self,
        row: db.ConfigVersion,
        domain: ConfigDomainId = DOMAIN,
        justification: str = JUSTIFICATION,
    ) -> bool:
        if row.commit_sha is None:
            return False
        repository = open_content(self.flows)
        body = ConfigDeploy(commit_sha=row.commit_sha, justification=justification, note=NOTE)
        number = row.version
        try:
            await self.as_user(
                self.author,
                lambda s: service.deploy(
                    s,
                    self.author,
                    self.settings,
                    domain,
                    number,
                    body,
                    repository,
                    datetime.now(UTC),
                ),
            )
        except ApiError as error:
            reason = error.details.get("reason")
            self.problems.append(
                f"v{number}: deploy to TEST refused ({error.status} {reason or error.message})"
            )
            return False
        return True

    async def cti_notebooks_in_prod(self) -> list[str]:
        """The root-relative ``taxii-cti`` notebooks that do **not** run in PROD (by the
        notebook file's hash, ND13)."""
        wanted = {
            cid: hashlib.sha256((CTI_VERSION_DIR / name).read_bytes()).hexdigest()
            for cid, name in CTI_NOTEBOOKS.items()
        }
        async with self.sessions() as session, session.begin():
            await apply_row_security(session, self.author)
            rows = await session.scalars(
                select(db.ConnectorVersion).where(
                    db.ConnectorVersion.connector_id.in_(sorted(wanted)),
                    db.ConnectorVersion.status == ConnectorVersionStatus.IN_PROD,
                )
            )
            running = {r.connector_id for r in rows if r.content_sha256 == wanted[r.connector_id]}
        return sorted(set(wanted) - running)

    async def stage_v2(
        self, domain: ConfigDomainId, commit: str, change: DemoChange | None = None
    ) -> str:
        """Demo version 2 of ``domain`` (AN-032): deployed, owner-approved, promoted when
        the gate allows it. Returns what happened, for the summary.

        A retired version 2 is ``compliance``'s, once demo version 3 replaced it in PROD
        (AN-051). The CTI variant of ``connectors`` is held in TEST until the root-relative
        notebooks are in PROD: PROD's version 1 notebooks never point at the external
        server (AN-039)."""
        change = V2_CHANGES[domain] if change is None else change
        row = await self.version_of(commit, domain)
        if row is None:
            self.problems.append(f"{domain.value}: the demo version 2 commit is not a version")
            return "missing"
        if row.status is ConfigVersionStatus.IN_PROD:
            return f"v{row.version} in PROD"
        if row.status is ConfigVersionStatus.RETIRED:
            return f"v{row.version} retired, a later version replaced it"
        if row.status is ConfigVersionStatus.VALIDATED and not await self.deploy(
            row, domain, change.justification
        ):
            return "not deployed"
        number = row.version
        hold = change is not V2_CHANGES[domain] and domain is ConfigDomainId.CONNECTORS
        owner = await principal_of(self.sessions, change.owner, change.owner_role)
        promoter = await principal_of(self.sessions, PROMOTER_ID, Role.PLATFORM_ADMIN)
        repository = open_content(self.flows)
        try:
            await self.as_user(owner, lambda s: self._approve(s, owner, domain, number, change))
            gate = await self.as_user(
                promoter,
                lambda s: service.promotion_gate(
                    s, promoter, self.settings, domain, number, repository, datetime.now(UTC)
                ),
            )
            if not gate.allowed:
                waiting = sorted(c.name.value for c in gate.checks if not c.passed)
                return f"v{number} approved in TEST, waiting for {', '.join(waiting)}"
            missing = await self.cti_notebooks_in_prod() if hold else []
            if missing:
                self.problems.append(
                    f"{domain.value} v{number}: approved in TEST, not promoted: the "
                    f"root-relative notebooks are not in PROD ({', '.join(missing)})"
                )
                return f"v{number} approved in TEST, waiting for the root-relative notebooks"
            await self.as_user(
                promoter,
                lambda s: self._promote(s, promoter, domain, number, gate, repository, change),
            )
        except ApiError as error:
            reason = error.details.get("reason")
            self.problems.append(
                f"{domain.value} v{number}: refused ({error.status} {reason or error.message})"
            )
            return "refused"
        return f"v{number} promoted to PROD by {PROMOTER_ID}"

    async def _approve(
        self,
        session: AsyncSession,
        owner: Principal,
        domain: ConfigDomainId,
        number: int,
        change: DemoChange,
    ) -> None:
        row = await store.version_row(session, domain, number)
        found = await store.latest_impact(session, row)
        if found is None or row.compiled_sha256 is None:
            raise SetupError(f"{domain.value} v{number}: no impact report to approve")
        body = ConfigOwnerApprove(
            compiled_sha256=row.compiled_sha256, impact_sha256=found.report_sha256, note=change.note
        )
        try:
            await service.approve_owner(
                session, owner, self.settings, domain, number, body, datetime.now(UTC)
            )
        except ApiError as error:
            if error.details.get("reason") != "already_approved":
                raise

    async def _promote(
        self,
        session: AsyncSession,
        promoter: Principal,
        domain: ConfigDomainId,
        number: int,
        gate: ConfigPromotionGate,
        repository: ContentRepository,
        change: DemoChange | None = None,
    ) -> None:
        row = await store.version_row(session, domain, number)
        found = await store.latest_impact(session, row)
        if found is None:
            raise SetupError(f"{domain.value} v{number}: no impact report to promote")
        why = (V2_CHANGES[domain] if change is None else change).justification
        shadows = [i for c in gate.checks for i in c.shadow_evaluation_ids]
        body = ConfigPromote(
            commit_sha=gate.commit_sha,
            compiled_sha256=gate.compiled_sha256,
            impact_sha256=found.report_sha256,
            reviewed_shadow_evaluation_ids=shadows,
            justification=why,
            restore_previous=RestorePrevious.ALLOWED,
            note="Demo setup: the owner approved, the gate allows it",
        )
        await service.promote(
            session, promoter, self.settings, domain, number, body, repository, datetime.now(UTC)
        )

    async def domains(self) -> dict[ConfigDomainId, ConfigDomain]:
        return {
            d.domain: d
            for d in await self.as_user(
                self.author,
                lambda s: service.list_domains(s, self.author, self.settings, datetime.now(UTC)),
            )
        }


def _ref(label: str, ref: ConfigVersionRef | None) -> str:
    return f"{label} -" if ref is None else f"{label} v{ref.version} ({ref.status.value})"


async def run(url: str, repository: Path, change: str, cti: CtiSource | None = None) -> int:
    engine = async_engine(url)
    try:
        sessions = async_sessionmaker(
            engine, expire_on_commit=False, sync_session_class=AppRoleSession
        )
        setup = Setup(
            engine=engine,
            sessions=sessions,
            flows=FlowApiSettings(repository=repository),
            settings=ConfigApiSettings(),
            author=await principal_of(sessions, AUTHOR_ID, Role.PLATFORM_ADMIN),
            problems=[],
        )
        activated = await setup.baseline()
        sys.stdout.write(
            "Version 1 in PROD: "
            + (
                f"the shipped baseline activated (KNOTS): {', '.join(d.value for d in activated)}\n"
                if activated
                else "already active\n"
            )
        )
        registered = await setup.sync()
        sys.stdout.write(
            f"Synced as admin1: {', '.join(registered) if registered else 'nothing new'}\n"
        )
        changes = v2_changes(cti)
        for other in OTHER_DOMAINS:
            extra = await setup.sync(other)
            if extra and other not in changes:
                setup.problems.append(
                    f"{other.value}: the sync registered {', '.join(extra)}; "
                    "its commit is not the shipped baseline"
                )
        for changed, demo in changes.items():
            commit = v2_commit(repository, changed, cti)
            if commit is None:
                setup.problems.append(f"{changed.value}: no demo version 2 commit")
                continue
            staged = await setup.stage_v2(changed, commit, demo)
            sys.stdout.write(f"Demo version 2 of {changed.value}: {staged}\n")
        v3 = v3_commit(repository)
        if v3 is None:
            setup.problems.append(f"{V3_DOMAIN.value}: no demo version 3 commit")
        else:
            staged = await setup.stage_v2(V3_DOMAIN, v3, V3_CHANGE)
            sys.stdout.write(f"Demo version 3 of {V3_DOMAIN.value}: {staged}\n")
        row = await setup.version_of(change)
        if row is None:
            setup.problems.append(f"the change commit {change[:10]} is not a version")
        elif row.status is ConfigVersionStatus.VALIDATED:
            if await setup.deploy(row):
                sys.stdout.write(
                    f"v{row.version} deployed to TEST by admin1 with its justification: "
                    "shadow evaluation running, impact report computed; waiting for "
                    "sbrunner (owner) and admin2 (promotion)\n"
                )
        elif row.status is not ConfigVersionStatus.IN_TEST:
            setup.problems.append(f"v{row.version} is {row.status.value}, not deployable")
        domains = await setup.domains()
    finally:
        await engine.dispose()
    for domain_id in ConfigDomainId:
        found = domains.get(domain_id)
        if found is None or found.prod is None:
            setup.problems.append(f"{domain_id.value}: no version in PROD (held or missing)")
            sys.stdout.write(f"  {domain_id.value:<11} PROD -\n")
            continue
        sys.stdout.write(
            f"  {domain_id.value:<11} {_ref('PROD', found.prod)}  {_ref('TEST', found.test)}\n"
        )
    for problem in setup.problems:
        sys.stderr.write(f"demo_config: {problem}\n")
    return 1 if setup.problems else 0


def breach_documents(source: Path) -> tuple[dict[str, bytes], dict[str, bytes]]:
    """The four documents of ``<source>/rbac/next/`` and its access suite: the version the
    demo proposes for personal-data breaches (AN-010)."""
    folder = source / "rbac" / BREACH_FOLDER
    documents = {p.stem: p.read_bytes() for p in sorted(folder.glob("*.yaml"))}
    if set(documents) != {"activation", "approvals", "attributes", "roles"}:
        raise SetupError(f"{folder} does not hold the four rbac documents")
    if HR_AFTER.encode() not in documents["attributes"]:
        raise SetupError(f"{folder} does not carry the demo change C14")
    suites = {p.name: p.read_bytes() for p in sorted((folder / TESTS).glob("*.yaml"))}
    if not suites:
        raise SetupError(f"{folder / TESTS} has no access suite")
    return documents, suites


def commit_breach_rules(repo: Path, source: Path, base: str | None = None) -> str | None:
    """One commit as admin1 with the breach version's documents over ``config/rbac/`` and
    its suite added to the bank's, unless HEAD holds them already. Returns the commit made.

    ``base``: the commit of the version in PROD. The breach version is C14 plus the breach
    and insider rules, so it is laid over PROD's ``config/rbac/`` (documents and the bank's
    suite), never over whatever a later change left at HEAD: a version that was promoted
    and rolled back again (13-config's GP-009 withdrawal) keeps its commit in git, and its
    suite would contradict C14's roles (AN-090)."""
    documents, suites = breach_documents(source)
    if base is not None:
        _git(repo, "rm", "-r", "-q", "--ignore-unmatch", "--", FOLDER)
        _git(repo, "checkout", base, "--", FOLDER)
    folder = repo / FOLDER
    (folder / TESTS).mkdir(parents=True, exist_ok=True)
    for name, data in documents.items():
        (folder / f"{name}.yaml").write_bytes(data)
    for name, data in suites.items():
        (folder / TESTS / name).write_bytes(data)
    _git(repo, "add", "--", FOLDER)
    staged = _git(repo, "diff", "--cached", "--name-only", "--", FOLDER)
    head_holds_the_breach_version = not staged
    if head_holds_the_breach_version:
        return None
    _git(repo, "commit", "-q", "-m", BREACH_MESSAGE, when=BREACH_AT)
    return _git(repo, "rev-parse", "HEAD")


def breach_commit(repo: Path) -> str | None:
    """The newest commit with the breach version's message."""
    found = _git(
        repo,
        "log",
        "-1",
        "--format=%H",
        "--fixed-strings",
        f"--grep={BREACH_MESSAGE}",
        "--",
        FOLDER,
        check=False,
    )
    return found or None


def holds_c14(repo: Path, commit: str | None) -> bool:
    """Whether the rbac documents of ``commit`` carry the demo change C14."""
    if commit is None:
        return False
    shown = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo), "show", f"{commit}:{FOLDER}/attributes.yaml"],  # noqa: S607 - git from PATH
        capture_output=True,
        text=True,
        check=False,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_NOSYSTEM": "1"},
    )
    return shown.returncode == 0 and HR_AFTER in shown.stdout


def push_content() -> str:
    """``DEMO_CONTENT_PUSH`` (the reset's compose command, run without a shell) with
    ``KNOTS_CONTENT_FETCH=fast-forward``; unset, the processes read the repository."""
    command = os.environ.get("DEMO_CONTENT_PUSH", "").strip()
    if not command:
        return "not pushed (DEMO_CONTENT_PUSH is not set)"
    done = subprocess.run(  # noqa: S603 - the reset's own command line, no shell
        shlex.split(command),
        env={**os.environ, "KNOTS_CONTENT_FETCH": "fast-forward"},
        capture_output=True,
        check=False,
    )
    if done.returncode != 0:
        tail = done.stderr.decode(errors="replace").strip().splitlines()[-3:]
        raise SetupError(f"the push into the content repository failed: {' / '.join(tail)}")
    return "pushed into the stack's content repository"


async def run_breach_rules(url: str, repository: Path, source: Path) -> int:
    """Step 7: the breach version committed, synced and deployed to TEST by admin1, once
    PROD runs C14. Prints one line ``breach-rules version=<n> status=<s> prod=<p>`` (ids
    only), which the e2e fixture reads. Exit 3 while PROD does not run C14 yet."""
    engine = async_engine(url)
    try:
        sessions = async_sessionmaker(
            engine, expire_on_commit=False, sync_session_class=AppRoleSession
        )
        setup = Setup(
            engine=engine,
            sessions=sessions,
            flows=FlowApiSettings(repository=repository),
            settings=ConfigApiSettings(),
            author=await principal_of(sessions, AUTHOR_ID, Role.PLATFORM_ADMIN),
            problems=[],
        )
        async with sessions() as session, session.begin():
            prod = await store.prod_row(session, DOMAIN)
        if prod is None:
            raise SetupError("no rbac version runs in PROD; run the reset first")
        existing = breach_commit(repository)
        row = None if existing is None else await setup.version_of(existing)
        if row is not None and row.status in {
            ConfigVersionStatus.IN_PROD,
            ConfigVersionStatus.DEGRADED,
        }:
            sys.stdout.write(
                f"breach-rules version={row.version} status={row.status.value} "
                f"prod={prod.version}\n"
            )
            return 0
        if not holds_c14(repository, prod.commit_sha):
            sys.stdout.write(
                f"breach-rules waiting: PROD runs v{prod.version}, not the demo change C14 "
                "(it comes first: one version in TEST at a time)\n"
            )
            return WAITING_FOR_C14
        made = commit_breach_rules(repository, source, prod.commit_sha)
        if made is not None:
            sys.stdout.write(f"Committed the breach rules as admin1: {made[:10]}\n")
            sys.stdout.write(f"{push_content()}\n")
        commit = breach_commit(repository)
        if commit is None:
            raise SetupError("the repository has no commit with the breach rules")
        registered = await setup.sync()
        sys.stdout.write(
            f"Synced as admin1: {', '.join(registered) if registered else 'nothing new'}\n"
        )
        row = await setup.version_of(commit)
        if row is None:
            raise SetupError("the breach rules commit is not a version")
        if row.status is ConfigVersionStatus.VALIDATED:
            await setup.deploy(row, DOMAIN, BREACH_JUSTIFICATION)
        row = await setup.version_of(commit)
    finally:
        await engine.dispose()
    if row is None:
        return 1
    for problem in setup.problems:
        sys.stderr.write(f"demo_config: {problem}\n")
    sys.stdout.write(
        f"breach-rules version={row.version} status={row.status.value} prod={prod.version}\n"
    )
    return 1 if setup.problems or row.status is not ConfigVersionStatus.IN_TEST else 0


def realm_clearance(user_id: str, realm: Path = REALM) -> Classification:
    """The user's ``clearance`` attribute in the demo realm (what a sign-in would bring);
    ``internal`` when missing."""
    try:
        data = json.loads(realm.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return Classification.INTERNAL
    for user in data.get("users", []) if isinstance(data, dict) else []:
        if isinstance(user, dict) and user.get("username") == user_id:
            values = user.get("attributes", {}).get("clearance", [])
            if values and values[0] in Classification.__members__.values():
                return Classification(values[0])
    return Classification.INTERNAL


async def person_of(
    sessions: async_sessionmaker[AsyncSession], user_id: str, role: Role
) -> Principal:
    """:func:`principal_of` with the realm's clearance: the breach stories decide on
    ``confidential`` tickets, as the person's own session would."""
    found = await principal_of(sessions, user_id, role)
    return replace(found, max_classification=realm_clearance(user_id))


def bound_prod(stack: ExitStack, rows: Sequence[db.ConfigVersion]) -> list[str]:
    """Bind every domain's PROD version, as a request of the API is bound (the loader's
    snapshot): the rules, the regimes and the privacy method in force."""
    bound: list[str] = []
    for row in rows:
        stack.enter_context(spec_for(row.domain).bind(store.value_of(row)))
        bound.append(f"{row.domain.value} v{row.version}")
    return bound


@dataclass
class StoryPlay:
    """One live story being played, with the people it names."""

    setup: Setup
    story: breaches.LiveStory
    opener: Principal
    assessor: Principal
    signer: Principal
    done: list[str] = field(default_factory=list)

    @property
    def privacy(self) -> CompiledPrivacy:
        found = active_privacy()
        if found is None:
            raise SetupError("no privacy version is in force")
        return found

    async def act[T](
        self, principal: Principal, step: Callable[[AsyncSession, datetime], Awaitable[T]]
    ) -> T:
        now = datetime.now(UTC)
        return await self.setup.as_user(principal, lambda s: step(s, now))

    async def breach_id(self) -> str | None:
        async def find(session: AsyncSession, _now: datetime) -> str | None:
            return await session.scalar(
                select(db.Ticket.id).where(
                    db.Ticket.type == TicketType.DATA_BREACH,
                    db.Ticket.parent_id == self.story.parent_id,
                    db.Ticket.title == self.story.title,
                )
            )

        return await self.act(self.assessor, find)

    async def open(self) -> str:
        story = self.story

        async def create(session: AsyncSession, now: datetime) -> str:
            parent = await tickets_service.require_readable(
                session, self.opener, story.parent_id, now
            )
            floor = parent.row.discovered_at or parent.model.created_at
            aware = await self._awareness(session, floor, now)
            body = BreachCreate(
                controller_id=story.controller_id,
                parent_id=story.parent_id,
                title=story.title,
                discovered_at=aware,
                discovered_rationale=story.awareness_rationale,
            )
            return await breach_service.create_breach(session, self.opener, body, now, self.privacy)

        return await self.act(self.opener, create)

    async def _awareness(self, session: AsyncSession, floor: datetime, now: datetime) -> datetime:
        """PD1: never before the parent, never after now. A processor's report (48226) is
        the time K. Zimmermann recorded the processor's confirmation on the incident."""
        if self.story.controller_id != breaches.EU:
            return now
        confirmed = await session.scalar(
            select(db.ActivityEntry.created_at)
            .where(
                db.ActivityEntry.ticket_id == self.story.parent_id,
                db.ActivityEntry.text_md.contains("confirmed exfiltration"),
            )
            .order_by(db.ActivityEntry.created_at)
            .limit(1)
        )
        if confirmed is None or confirmed < floor or confirmed > now:
            return now
        return confirmed

    async def breach(self, session: AsyncSession, principal: Principal, now: datetime) -> Breach:
        found = await self.breach_id()
        if found is None:
            raise SetupError(f"{self.story.key}: the breach is missing")
        return await load_breach(session, principal, found, now, for_update=True)

    async def play(self) -> str:
        ticket_id = await self.breach_id()
        if ticket_id is None:
            ticket_id = await self.open()
            self.done.append("opened")
        await self._take(ticket_id)
        await self._assess()
        await self._sign_off()
        await self._decide()
        await self._transition("signed_off", "notifying")
        await self._draft_and_submit()
        await self._notice()
        await self._transition("notifying", "closed")
        return ticket_id

    async def _state(self) -> str:
        async def read(session: AsyncSession, now: datetime) -> str:
            return (await self.breach(session, self.assessor, now)).state

        return await self.act(self.assessor, read)

    async def _take(self, ticket_id: str) -> None:
        if await self._state() != "new":
            return

        async def take(session: AsyncSession, now: datetime) -> None:
            body = AssignRequest(assignee_id=self.assessor.user_id)
            await ticket_mutations.assign(session, self.assessor, ticket_id, body, now)

        await self.act(self.assessor, take)
        await self._transition("new", "assessing")
        self.done.append("taken")

    async def _transition(self, before: str, after: str) -> None:
        if await self._state() != before:
            return

        async def move(session: AsyncSession, now: datetime) -> None:
            breach = await self.breach(session, self.assessor, now)
            body = TransitionRequest(to_state=after)
            await ticket_mutations.transition(session, self.assessor, breach.id, body, now)

        await self.act(self.assessor, move)
        self.done.append(after)

    async def _assess(self) -> None:
        story = self.story

        async def assess(session: AsyncSession, now: datetime) -> bool:
            breach = await self.breach(session, self.assessor, now)
            if await records.current_revision(session, breach.id) is not None:
                return False
            content = story.content
            if story.controller_id == breaches.EU:
                notified = breach.ticket.row.discovered_at or now
                processor = ProcessorReport(name="Managed print provider", notified_at=notified)
                content = content.model_copy(update={"processor": processor})
            body = BreachAssessmentUpdate(base_revision=0, content=content)
            await breach_service.update_assessment(
                session, self.assessor, breach, body, now, self.privacy
            )
            return True

        if await self.act(self.assessor, assess):
            self.done.append("assessed")

    async def _sign_off(self) -> None:
        if await self._state() != "assessing":
            return

        async def ask(session: AsyncSession, now: datetime) -> tuple[int, str]:
            breach = await self.breach(session, self.assessor, now)
            current = await records.current_revision(session, breach.id)
            if current is None:
                raise SetupError(f"{self.story.key}: no assessment to sign off")
            body = BreachSignOffRequest(revision=current.number, sha256=current.row.sha256)
            await breach_service.request_sign_off(
                session, self.assessor, breach, body, self.privacy
            )
            return current.number, current.row.sha256

        _, sha = await self.act(self.assessor, ask)

        async def sign(session: AsyncSession, now: datetime) -> None:
            breach = await self.breach(session, self.signer, now)
            body = BreachDecision(decision=ApprovalDecision.APPROVE, sha256=sha)
            await breach_service.decide_sign_off(
                session, self.signer, breach, body, now, self.privacy
            )

        await self.act(self.signer, sign)
        self.done.append("signed off")

    async def _decide(self) -> None:
        async def decide(session: AsyncSession, now: datetime) -> int:
            breach = await self.breach(session, self.assessor, now)
            catalog = get_catalog()
            visible = ClassificationVisibility().entities(self.assessor)
            made = 0
            stored = await compliance_service.load_stored(session, [breach.id])
            for regime_id, applies, criteria, rationale in self.story.decisions:
                current = compliance_service.recorded_assessment(
                    stored.rows.get((breach.id, regime_id))
                )
                if current is not None and current.status is not AssessmentStatus.PENDING:
                    continue
                doc = await compliance_service.regime_for_reporting(
                    session, catalog, regime_id, breach.ticket
                )
                body = AssessmentDecision(
                    applies=applies, criteria_met=list(criteria), rationale=rationale
                )
                await compliance_service.decide_assessment(
                    session, self.assessor, breach.ticket, doc, body, now, visible
                )
                made += 1
            return made

        if await self.act(self.assessor, decide):
            self.done.append("regimes decided")

    async def _draft_and_submit(self) -> None:
        draft = self.story.draft

        async def write(session: AsyncSession, now: datetime) -> tuple[str, str] | None:
            breach = await self.breach(session, self.assessor, now)
            for row in await records.drafts_of(session, breach.id):
                if (row.regime_id, row.rule_id) == (draft.regime_id, draft.rule_id):
                    return None
            body = BreachDraftCreate(
                regime_id=draft.regime_id, rule_id=draft.rule_id, text_md=draft.text_md
            )
            visible = ClassificationVisibility().entities(self.assessor)
            row = await breach_service.create_draft(
                session,
                self.assessor,
                breach,
                body,
                now,
                get_catalog(),
                visible,
                self.privacy,
            )
            return str(row.id), row.sha256

        written = await self.act(self.assessor, write)
        if written is not None:
            draft_id, sha = written

            async def approve(session: AsyncSession, now: datetime) -> None:
                breach = await self.breach(session, self.signer, now)
                row = await draft_row(session, breach.id, UUID(draft_id))
                body = BreachDecision(decision=ApprovalDecision.APPROVE, sha256=sha)
                await breach_service.decide_draft(
                    session, self.signer, breach, row, body, now, self.privacy
                )

            await self.act(self.signer, approve)
            self.done.append("draft approved")

        async def submit(session: AsyncSession, now: datetime) -> bool:
            breach = await self.breach(session, self.assessor, now)
            stored = await compliance_service.load_stored(session, [breach.id])
            earlier = stored.submissions.get((breach.id, draft.regime_id), [])
            if any(s.rule_id == draft.rule_id for s in earlier):
                return False
            doc = await compliance_service.regime_for_reporting(
                session, get_catalog(), draft.regime_id, breach.ticket
            )
            aware = breach.ticket.row.discovered_at or now
            late = (now - aware).total_seconds() > 72 * 3600
            body = SubmissionCreate(
                rule_id=draft.rule_id,
                submitted_at=now,
                authority_reference=draft.reference,
                delay_reason=(
                    "Recorded after the 72 hours: the demo story was played later than the "
                    "processor's report."
                    if late
                    else None
                ),
            )
            await compliance_service.record_submission(
                session, self.assessor, breach.ticket, doc, body, now
            )
            return True

        if await self.act(self.assessor, submit):
            self.done.append("submission recorded")

    async def _notice(self) -> None:
        notice = self.story.notice

        async def write(session: AsyncSession, now: datetime) -> tuple[str, str] | None:
            breach = await self.breach(session, self.assessor, now)
            if await records.notices_of(session, breach.id):
                return None
            body = BreachNoticeCreate(
                template_id=notice.template_id, sections=list(notice.sections)
            )
            visible = ClassificationVisibility().entities(self.assessor)
            row = await breach_service.create_notice(
                session, self.assessor, breach, body, now, visible, self.privacy
            )
            return str(row.id), row.sha256

        written = await self.act(self.assessor, write)
        if written is None:
            return
        notice_id, sha = written

        async def approve(session: AsyncSession, now: datetime) -> None:
            breach = await self.breach(session, self.signer, now)
            row = await notice_row(session, breach.id, UUID(notice_id))
            body = BreachDecision(decision=ApprovalDecision.APPROVE, sha256=sha)
            await breach_service.decide_notice(
                session, self.signer, breach, row, body, now, self.privacy
            )

        await self.act(self.signer, approve)

        async def sent(session: AsyncSession, now: datetime) -> None:
            breach = await self.breach(session, self.assessor, now)
            row = await notice_row(session, breach.id, UUID(notice_id))
            body = BreachNoticeSent(
                channel=NoticeChannel(notice.channel),
                recipient_count=notice.recipient_count,
                sent_at=now,
                mailing_reference=notice.mailing_reference,
            )
            await breach_service.record_sent(session, self.assessor, breach, row, body, now)

        await self.act(self.assessor, sent)
        self.done.append("notice approved and recorded as sent")


async def parent_exists(setup: Setup, principal: Principal, ticket_id: str) -> bool:
    async def find(session: AsyncSession) -> bool:
        return (
            await session.scalar(select(db.Ticket.id).where(db.Ticket.id == ticket_id)) is not None
        )

    return await setup.as_user(principal, find)


async def run_breach_stories(url: str, repository: Path) -> int:
    """Step 8: every live breach story, once the breach rules run in PROD. A story whose
    parent work item is missing (the operators did not create it) is skipped and named.
    Reports ids, states and step names only."""
    engine = async_engine(url)
    problems: list[str] = []
    try:
        sessions = async_sessionmaker(
            engine, expire_on_commit=False, sync_session_class=AppRoleSession
        )
        setup = Setup(
            engine=engine,
            sessions=sessions,
            flows=FlowApiSettings(repository=repository),
            settings=ConfigApiSettings(),
            author=await principal_of(sessions, AUTHOR_ID, Role.PLATFORM_ADMIN),
            problems=problems,
        )
        async with sessions() as session, session.begin():
            rows = [r for d in ConfigDomainId if (r := await store.prod_row(session, d))]
        with ExitStack() as stack:
            bound = bound_prod(stack, rows)
            sys.stdout.write(f"In force: {', '.join(bound)}\n")
            if not ticket_type_enabled(TicketType.DATA_BREACH):
                sys.stdout.write(
                    "breach-stories waiting: the rbac version in PROD names no data_breach "
                    "(promote the breach rules first)\n"
                )
                return WAITING_FOR_C14
            for story in breaches.LIVE_STORIES:
                opener_role = Role.SOC_LEAD if story.opener == "kzimmermann" else Role.ANALYST_L2
                player = StoryPlay(
                    setup=setup,
                    story=story,
                    opener=await person_of(sessions, story.opener, opener_role),
                    assessor=await person_of(sessions, story.assessor, Role.APPROVER),
                    signer=await person_of(sessions, story.signer, Role.APPROVER),
                )
                if not await parent_exists(setup, player.opener, story.parent_id):
                    problems.append(f"{story.key}: {story.parent_id} does not exist; skipped")
                    continue
                try:
                    ticket_id = await player.play()
                except ApiError as error:
                    reason = error.details.get("reason")
                    problems.append(
                        f"{story.key}: refused after {', '.join(player.done) or 'nothing'} "
                        f"({error.status} {reason or error.message})"
                    )
                    continue
                state = await player._state()
                sys.stdout.write(
                    f"{story.key}: {ticket_id} {state}: {', '.join(player.done) or 'nothing new'}\n"
                )
    finally:
        await engine.dispose()
    for problem in problems:
        sys.stderr.write(f"demo_config: {problem}\n")
    return 1 if problems else 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scripts/demo_config.py", description=(__doc__ or "").splitlines()[0]
    )
    parser.add_argument("--repository", type=Path, default=ROOT / "var" / "flows-repo")
    parser.add_argument("--source", type=Path, default=ROOT / "config")
    steps = parser.add_mutually_exclusive_group()
    steps.add_argument(
        "--breach-rules",
        action="store_true",
        help="step 7 (AN-015): the breach rules as rbac demo version 3 into TEST, after C14",
    )
    steps.add_argument(
        "--breach-stories",
        action="store_true",
        help="step 8 (AN-015): the live breach stories, once the breach rules run in PROD",
    )
    args = parser.parse_args(argv)
    repository = Path(args.repository).resolve()
    try:
        url = database_url()
        cti = cti_source()
        if cti is not None:
            sys.stdout.write(
                f"The homelab's CTI source: taxii-cti instance {cti.instance_id} at "
                f"{cti.host} (demo version 2 of connectors without taxii-cti-publish)\n"
            )
        ensure_repository(repository)
        if args.breach_rules:
            return asyncio.run(run_breach_rules(url, repository, Path(args.source).resolve()))
        if args.breach_stories:
            return asyncio.run(run_breach_stories(url, repository))
        made = commit_content(repository, Path(args.source).resolve(), cti)
        for label, sha in (("baseline", made.baseline), ("change", made.change)):
            if sha is not None:
                sys.stdout.write(f"Committed the {label} as admin1: {sha[:10]}\n")
        for domain, sha in made.domains.items():
            sys.stdout.write(f"Committed config/{domain.value} as admin1: {sha[:10]}\n")
        for domain, sha in made.changes.items():
            sys.stdout.write(f"Committed demo version 2 of {domain.value} as admin1: {sha[:10]}\n")
        code = asyncio.run(run(url, repository, change_commit(repository), cti))
    except SetupError as error:
        sys.stderr.write(f"demo_config: {error}\n")
        return 2
    return code


if __name__ == "__main__":
    sys.exit(main())
