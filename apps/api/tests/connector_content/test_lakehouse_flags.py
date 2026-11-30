"""LY-032: a definition with named statements (hunt and baseline templates) needs the owner
team from its first version on, and the lakehouse has a TEST stage (the mock world models
the Databricks workspace)."""

from pathlib import Path

from vibesoar_api.connector_content.common import promotable
from vibesoar_api.connector_content.files import baseline_ids
from vibesoar_api.connector_content.validation import flags_against
from vibesoar_connector_sdk.content import read_directory

CONNECTORS = Path(__file__).resolve().parents[4] / "connectors"


def test_a_first_version_with_statements_needs_the_owner() -> None:
    lakehouse = read_directory(CONNECTORS / "databricks-lakehouse").compile().compiled
    flags = flags_against(None, lakehouse)
    assert (flags.reads_changed, flags.actions_changed, flags.owner_approval_required) == (
        True,
        False,
        True,
    )
    reads_only = read_directory(CONNECTORS / "defender-xdr").compile().compiled
    assert not flags_against(None, reads_only).owner_approval_required


def test_the_lakehouse_is_promotable_but_not_in_the_baseline() -> None:
    assert promotable("databricks-lakehouse")
    assert "databricks-lakehouse" not in baseline_ids(CONNECTORS)
    assert len(baseline_ids(CONNECTORS)) == 17
