"""Alembic environment. Configured in code by :mod:`vibesoar_db.migrate`, no alembic.ini."""

from alembic import context
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, text

from vibesoar_db.engine import sync_engine
from vibesoar_db.migrate import include_name
from vibesoar_db.models import Base

target_metadata = Base.metadata

OWNER_ROLE = "vibesoar_owner"
OWNER_REVISION = "0010"
"""From this revision on, every object belongs to ``vibesoar_owner`` (VS-011 review M6)."""


def owned_by_owner_role(connection: Connection) -> bool:
    """True when the database is at or past ``0010``: migrations then act as the owner."""
    current = MigrationContext.configure(connection).get_current_revision()
    if current is None:
        return False
    script = ScriptDirectory.from_config(context.config)
    return any(r.revision == OWNER_REVISION for r in script.iterate_revisions(current, "base"))


def act_as_owner(connection: Connection) -> None:
    """Transaction-local: new objects belong to the owner role, never to the migration
    login. Fails closed when the login is not a member of it."""
    connection.execute(text(f"SET LOCAL ROLE {OWNER_ROLE}"))


def run(connection: Connection) -> None:
    context.configure(
        connection=connection, target_metadata=target_metadata, include_name=include_name
    )
    with context.begin_transaction():
        if owned_by_owner_role(connection):
            act_as_owner(connection)
        context.run_migrations()


def run_online() -> None:
    connection = context.config.attributes.get("connection")
    if isinstance(connection, Connection):
        run(connection)
        return
    url = context.config.get_main_option("vibesoar.url")
    engine = sync_engine(url)
    try:
        with engine.connect() as conn:
            run(conn)
    finally:
        engine.dispose()


if context.is_offline_mode():
    msg = "offline SQL generation is not supported"
    raise RuntimeError(msg)
run_online()
