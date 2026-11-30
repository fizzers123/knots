"""What the Gold runtime loads (NB-034): a capability's PROD ``gold.ipynb`` (its hash
checked, its metadata the contract's, its schedule within 5 s to 24 h), the Silver
notebooks with a schedule, the shipped baseline, and the host's catalog with the Gold
kernels next to the Bronze ones."""

from pathlib import Path

import pytest
from knots.notebook import sha256

from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_worker.capability_data.catalog import (
    BaselineNotebooks,
    CatalogError,
    CombinedCatalog,
    GoldNotebook,
    Loaded,
    ProdNotebooks,
    SilverSchedule,
    StaticNotebooks,
)
from vibesoar_worker.kernels.spec import KernelSpec

from .conftest import PROJECT, JsonObject, Sessions, add_gold_version, gold_meta, notebook_bytes

SILVER_META: JsonObject = {
    "kind": "silver",
    "capability": "identity",
    "source": "entra-id",
    "inputs": [{"dataset": "bronze.entra-id"}],
    "outputs": ["silver.cloud_accounts"],
}


def test_a_gold_notebook_loads_with_its_kernel_and_schedule() -> None:
    loaded = GoldNotebook.load("detection/gold", 3, notebook_bytes(gold_meta(60), PROJECT))
    assert loaded.kernel_id == "gold:detection"
    assert loaded.version == 3
    assert loaded.every_seconds == 60
    scheduled = loaded.scheduled()
    assert scheduled is not None
    assert scheduled.key == "gold:detection"
    assert loaded.covers("silver.signals", "sentinel")
    assert not loaded.covers("silver.cloud_sign_ins", "entra-id")


@pytest.mark.parametrize(
    ("notebook_id", "data", "code"),
    [
        ("detection/gold", notebook_bytes(gold_meta(4), PROJECT), "schedule_out_of_bounds"),
        ("detection/gold", b"{}", "metadata_invalid"),
        ("detection/gold", notebook_bytes(SILVER_META, "x = 1\n"), "not_a_gold_notebook"),
        ("ueba/gold", notebook_bytes(gold_meta(), PROJECT), "not_a_gold_notebook"),
        ("detection/gold", notebook_bytes(gold_meta(), "import socket\n"), "lint_failed"),
    ],
)
def test_a_gold_notebook_that_fails_a_check_is_refused(
    notebook_id: str, data: bytes, code: str
) -> None:
    with pytest.raises(CatalogError) as refused:
        GoldNotebook.load(notebook_id, 1, data)
    assert refused.value.code == code


def test_a_silver_schedule_ticks_its_sources_intake() -> None:
    meta: JsonObject = {**SILVER_META, "schedule": {"everySeconds": 300}}
    found = SilverSchedule.load("identity/silver-entra-id", 2, notebook_bytes(meta, "x = 1\n"))
    assert found is not None
    assert found.intake_kernel == "intake:entra-id"
    assert found.scheduled().key == "silver:entra-id"
    assert SilverSchedule.load("identity/silver-entra-id", 2, notebook_bytes(SILVER_META)) is None
    with pytest.raises(CatalogError):
        SilverSchedule.load("detection/gold", 1, notebook_bytes(gold_meta(), PROJECT))


def test_the_baseline_reads_gold_and_scheduled_silver(tmp_path: Path) -> None:
    (tmp_path / "detection").mkdir()
    (tmp_path / "identity").mkdir()
    (tmp_path / "detection" / "gold/gold.ipynb").parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / "detection" / "gold/gold.ipynb").write_bytes(notebook_bytes(gold_meta(), PROJECT))
    (tmp_path / "detection" / "bronze/bronze-sentinel.ipynb").parent.mkdir(
        parents=True, exist_ok=True
    )
    (tmp_path / "detection" / "bronze/bronze-sentinel.ipynb").write_bytes(b"not read")
    meta: JsonObject = {**SILVER_META, "schedule": {"everySeconds": 300}}
    (tmp_path / "identity" / "silver/silver-entra-id.ipynb").parent.mkdir(
        parents=True, exist_ok=True
    )
    (tmp_path / "identity" / "silver/silver-entra-id.ipynb").write_bytes(
        notebook_bytes(meta, "x = 1\n")
    )
    (tmp_path / "identity" / "gold/gold.ipynb").parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / "identity" / "gold/gold.ipynb").write_bytes(b"{}")
    baseline = BaselineNotebooks(tmp_path)
    loaded = baseline._read()
    assert [g.kernel_id for g in loaded.gold] == ["gold:detection"]
    assert [s.source for s in loaded.silver] == ["entra-id"]
    assert baseline.refused == {"identity/gold": "metadata_invalid"}


async def test_the_prod_catalog_loads_the_prod_version_with_its_hash_checked(
    sessions: Sessions, owner: Sessions
) -> None:
    """A version is read once; a second load reads nothing again."""
    v1 = notebook_bytes(gold_meta(), PROJECT)
    v2 = notebook_bytes(gold_meta(), PROJECT + "\n# v2\n")
    await add_gold_version(owner, v1, version=1, status=FlowVersionStatus.IN_PROD)
    await add_gold_version(owner, v2, version=2, status=FlowVersionStatus.IN_TEST)
    files = {f"{1:040x}": v1, f"{2:040x}": v2}
    reads: list[str] = []

    async def read(notebook_id: str, commit: str, digest: str) -> bytes:
        reads.append(commit)
        assert notebook_id == "detection/gold"
        assert digest == sha256(files[commit])
        return files[commit]

    catalog = ProdNotebooks(sessions, read)
    loaded = await catalog.load()
    assert [(g.kernel_id, g.version) for g in loaded.gold] == [("gold:detection", 1)]
    await catalog.load()
    assert reads == [f"{1:040x}"]

    async def tampered(notebook_id: str, commit: str, digest: str) -> bytes:
        del notebook_id, commit, digest
        return v2

    refused = ProdNotebooks(sessions, tampered)
    assert (await refused.load()).gold == ()
    assert refused.refused == {"detection/gold": "hash_mismatch"}


async def test_the_hosts_catalog_has_the_gold_kernels_next_to_the_bronze_ones() -> None:
    """An outage of the Gold source keeps the Gold kernels of the last read, and the Bronze
    ones are untouched."""
    bronze = KernelSpec(
        notebook_id="detection/bronze-sentinel",
        version=1,
        notebook=notebook_bytes(
            {
                "kind": "bronze_intake",
                "capability": "detection",
                "source": "sentinel",
                "outputs": ["bronze.sentinel"],
                "requests": {"alerts": {"effect": "read", "method": "GET", "path": "/a"}},
            },
            "import knots\nknots.tick()\n",
        ),
    )

    class Inner:
        async def kernels(self) -> list[KernelSpec]:
            return [bronze]

    gold = GoldNotebook.load("detection/gold", 1, notebook_bytes(gold_meta(), PROJECT))
    source = StaticNotebooks(gold=[gold])
    catalog = CombinedCatalog(Inner(), source)
    assert [s.kernel_id for s in await catalog.kernels()] == ["intake:sentinel", "gold:detection"]

    class Broken:
        async def load(self) -> Loaded:
            raise OSError("the database is away")

    catalog._source = Broken()
    assert [s.kernel_id for s in await catalog.kernels()] == ["intake:sentinel", "gold:detection"]
