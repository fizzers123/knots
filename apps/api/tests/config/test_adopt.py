"""FT-093: ``vs-config compliance-export`` and ``vs-config adopt --domain compliance``.

An installation whose compliance data directory (``VIBESOAR_COMPLIANCE_DATA_DIR``) decides
anything else than the shipped data holds the domain's baseline (``holds``): the directory
keeps deciding until the installation exports it, commits it, and adopts that commit as
version 1, which must decide exactly what the directory decides (as for ``sla``, FT-040).
"""

import json
import shutil
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config import activation, cli, store
from vibesoar_api.config.content import DomainFiles
from vibesoar_compliance.catalog import DEFAULT_DATA_DIR
from vibesoar_compliance.config.compiler import compile_compliance, directory_documents
from vibesoar_contracts.config import (
    AUDIT_BASELINE_ACTIVATED,
    ConfigActivationKind,
    ConfigDomainId,
    ConfigVersionStatus,
)
from vibesoar_db import models as db

from .conftest import NOW, outbox_count, outbox_since
from .test_reporting_ceiling import ISG_2, ISG_24, _prod_row, sla_slow

COMPLIANCE = ConfigDomainId.COMPLIANCE
ISG_12 = b"- { anchor: discovered, amount: 12, unit: hours }"


def _own_directory(target: Path, new: bytes) -> Path:
    """The shipped data with ISG's initial report ``new`` after discovery."""
    shutil.copytree(DEFAULT_DATA_DIR, target)
    isg = target / "regimes" / "ch-isg.yaml"
    text = isg.read_bytes()
    assert ISG_24 in text
    isg.write_bytes(text.replace(ISG_24, new, 1))
    return target


@pytest.fixture
def own_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    found = _own_directory(tmp_path / "compliance-data", ISG_12)
    monkeypatch.setenv("VIBESOAR_COMPLIANCE_DATA_DIR", str(found))
    return found


@pytest.fixture
def session(own_dir: Path, session: AsyncSession) -> AsyncSession:
    """The world of this folder, started with the installation's own directory (``own_dir``
    comes first): the compliance baseline is held, so no compliance version exists."""
    return session


def _files(documents: dict[str, bytes]) -> DomainFiles:
    return DomainFiles(
        COMPLIANCE, {f"config/compliance/{name}.yaml": data for name, data in documents.items()}
    )


async def _adopt(session: AsyncSession, files: DomainFiles) -> activation.AdoptResult:
    return await activation.adopt(
        session,
        domain=COMPLIANCE,
        files=files,
        commit_sha="a" * 40,
        reason="FT-093 test: the bank's reviewed compliance data",
        operator="os:operator",
        now=NOW,
    )


async def test_the_baseline_is_held_for_the_own_directory(session: AsyncSession) -> None:
    assert await store.prod_row(session, COMPLIANCE) is None


async def test_the_own_directory_is_adopted_as_version_1(
    session: AsyncSession, own_dir: Path
) -> None:
    """Adopted once as version 1 of the domain; a second adoption is refused."""
    before = await outbox_count(session)
    result = await _adopt(session, _files(directory_documents(own_dir)))
    assert (result.domain, result.version) == (COMPLIANCE, 1)
    row = await store.prod_row(session, COMPLIANCE)
    assert row is not None
    assert (row.status, row.commit_sha, row.compiled_sha256) == (
        ConfigVersionStatus.IN_PROD,
        "a" * 40,
        result.compiled_sha256,
    )
    kind = await session.scalar(
        select(db.ConfigActivation.kind).where(db.ConfigActivation.version_id == row.id)
    )
    assert kind is ConfigActivationKind.BASELINE
    [event] = await outbox_since(session, before)
    assert event.event_type == AUDIT_BASELINE_ACTIVATED
    assert event.payload["adoptedFrom"] == "compliance_data_dir"
    assert event.payload["domain"] == "compliance"
    with pytest.raises(activation.ActivationError) as again:
        await _adopt(session, _files(directory_documents(own_dir)))
    assert again.value.reason == "already_activated"


async def test_documents_that_decide_anything_else_are_refused(session: AsyncSession) -> None:
    """The shipped documents are not what the installation's own directory decides."""
    shipped = directory_documents(DEFAULT_DATA_DIR)
    with pytest.raises(activation.ActivationError) as refused:
        await _adopt(session, _files(shipped))
    assert refused.value.reason == "differs_from_legacy"
    assert await store.prod_row(session, COMPLIANCE) is None


async def test_documents_that_do_not_compile_are_refused(
    session: AsyncSession, own_dir: Path
) -> None:
    documents = directory_documents(own_dir)
    documents["regime-ch-isg"] = b"schemaVersion: 1\nunknownKey: true\n"
    with pytest.raises(activation.ActivationError) as refused:
        await _adopt(session, _files(documents))
    assert refused.value.reason == "documents_refused"


async def test_rbac_is_never_adopted(session: AsyncSession, own_dir: Path) -> None:
    with pytest.raises(activation.ActivationError) as refused:
        await activation.adopt(
            session,
            domain=ConfigDomainId.RBAC,
            files=_files(directory_documents(own_dir)),
            commit_sha="a" * 40,
            reason="FT-093 test",
            operator="os:operator",
            now=NOW,
        )
    assert refused.value.reason == "not_adoptable"


async def test_an_adoption_into_a_conflicting_pair_is_refused(
    session: AsyncSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Activated second: the compliance adoption meets the SLA version PROD runs."""
    fast = _own_directory(tmp_path / "fast-data", ISG_2)
    monkeypatch.setenv("VIBESOAR_COMPLIANCE_DATA_DIR", str(fast))
    await _prod_row(session, ConfigDomainId.SLA, sla_slow())
    with pytest.raises(activation.ActivationError) as refused:
        await _adopt(session, _files(directory_documents(fast)))
    assert refused.value.reason == "sla_exceeds_reporting_clock"


def test_compliance_export_writes_the_directory_as_documents(
    own_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "export"
    assert cli.main(["compliance-export", "--out", str(out)]) == 0
    written = {p.stem: p.read_bytes() for p in sorted(out.glob("*.yaml"))}
    assert written == directory_documents(own_dir)
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert {line["check"] for line in lines} == {
        "compliance-export",
        "compliance-export:baseline",
    }
    assert lines[-1] == {
        "check": "compliance-export:baseline",
        "passed": True,
        "matchesBaseline": False,
    }
    assert all(
        set(line) <= {"check", "passed", "document", "bytes", "matchesBaseline"} for line in lines
    )


def test_adopt_names_compliance(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["adopt", "--help"])
    assert "compliance" in capsys.readouterr().out


async def test_an_adopted_version_returns_to_prod_by_break_glass(
    session: AsyncSession, own_dir: Path
) -> None:
    """Migration 0045: an activated version returns to PROD although nobody promoted it."""
    adopted = await _adopt(session, _files(directory_documents(own_dir)))
    await _prod_row(session, COMPLIANCE, compile_compliance(directory_documents(own_dir)))
    current = await store.prod_row(session, COMPLIANCE)
    assert current is not None
    assert current.version == 2
    result = await activation.break_glass(
        session,
        domain=COMPLIANCE,
        number=adopted.version,
        reason="FT-093 test: back to the adopted version",
        operator="os:operator",
        now=NOW,
    )
    assert (result.version, result.from_version) == (1, 2)
    back = await store.prod_row(session, COMPLIANCE)
    assert back is not None
    assert back.version == 1
