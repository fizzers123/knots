import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from vibesoar_db.models import Ticket
from vibesoar_db.seed import UnknownScenarioError, available_scenarios, run_scenario


def test_scenarios_are_discovered() -> None:
    assert {"demo", "smoke"} <= set(available_scenarios())


def test_unknown_scenario_is_an_error() -> None:
    with pytest.raises(UnknownScenarioError, match="unknown scenario"):
        run_scenario("does-not-exist", Session())


def test_demo_runs_on_an_empty_database(engine: Engine) -> None:
    """Rolled back afterwards: the demo seeds rows of types that later migrations add
    (``data_breach``, AN-015), and the downgrade tests that share this database must find
    none of them."""
    with Session(engine) as session:
        transaction = session.begin()
        run_scenario("demo", session)
        assert (session.scalar(select(func.count()).select_from(Ticket)) or 0) > 0
        transaction.rollback()


def test_smoke_is_idempotent(engine: Engine) -> None:
    for _ in range(2):
        with Session(engine) as session, session.begin():
            run_scenario("smoke", session)
    with Session(engine) as session:
        smoke = select(func.count()).select_from(Ticket).where(Ticket.id == "SEC-INC-0001")
        assert session.scalar(smoke) == 1
