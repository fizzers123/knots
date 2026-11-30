"""Run Alembic migrations from code."""

import re
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext

from vibesoar_db.engine import sync_engine
from vibesoar_db.settings import DbSettings

MIGRATIONS = Path(__file__).parent / "migrations"
EXTERNAL_TABLE_PREFIXES = ("procrastinate",)
"""Tables owned by vendored SQL, not by our models. Autogenerate must ignore them."""
PARTITION_TABLE = re.compile(r"^bronze_events_p[0-9]{8}$")
"""Daily partitions of ``bronze_events`` (migration 0021): the parent is in the models, the
partitions are created and dropped by ``bronze_ensure_partitions()`` and ``bronze_purge()``."""


def include_name(name: str | None, type_: str, parent_names: object) -> bool:
    """Alembic filter: skip tables that belong to vendored schemas, and partitions."""
    if type_ != "table" or name is None:
        return True
    return not (name.startswith(EXTERNAL_TABLE_PREFIXES) or PARTITION_TABLE.match(name))


def escaped_for_interpolation(value: str) -> str:
    """Alembic's config interpolates ``%``, which may appear in URL-encoded passwords."""
    return value.replace("%", "%%")


def alembic_config(url: str | None = None) -> Config:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    raw = url if url is not None else DbSettings().database_url.get_secret_value()
    config.set_main_option("vibesoar.url", escaped_for_interpolation(raw))
    return config


def upgrade(url: str | None = None, revision: str = "head") -> None:
    command.upgrade(alembic_config(url), revision)


def downgrade(revision: str, url: str | None = None) -> None:
    command.downgrade(alembic_config(url), revision)


def current_revision(url: str | None = None) -> str | None:
    engine = sync_engine(url)
    try:
        with engine.connect() as conn:
            return MigrationContext.configure(conn).get_current_revision()
    finally:
        engine.dispose()
