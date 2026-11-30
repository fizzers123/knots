"""``vs-db``: migrate, seed and inspect the database."""

import argparse
import sys

import psycopg
from sqlalchemy.orm import Session

from vibesoar_db import login_roles, migrate
from vibesoar_db.engine import sync_engine
from vibesoar_db.seed import UnknownScenarioError, available_scenarios, run_scenario
from vibesoar_db.settings import DbSettings


def _seed(name: str) -> None:
    engine = sync_engine()
    try:
        with Session(engine) as session, session.begin():
            run_scenario(name, session)
    finally:
        engine.dispose()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="vs-db")
    sub = parser.add_subparsers(dest="command", required=True)
    up = sub.add_parser("migrate", help="upgrade to the latest (or a given) revision")
    up.add_argument("revision", nargs="?", default="head")
    down = sub.add_parser("downgrade", help="downgrade to a revision, for example base")
    down.add_argument("revision")
    seed = sub.add_parser("seed", help=f"run a seed scenario: {', '.join(available_scenarios())}")
    seed.add_argument("scenario")
    sub.add_parser("current", help="print the current revision")
    sub.add_parser(
        "login-roles",
        help="create or update the vibesoar_app, vibesoar_worker and vibesoar_audit logins",
    )
    args = parser.parse_args(argv)

    if args.command == "migrate":
        migrate.upgrade(revision=args.revision)
    elif args.command == "downgrade":
        migrate.downgrade(args.revision)
    elif args.command == "seed":
        try:
            _seed(args.scenario)
        except UnknownScenarioError as error:
            parser.error(str(error))
        sys.stdout.write(f"seeded {args.scenario}\n")
    elif args.command == "login-roles":
        try:
            roles = login_roles.planned_roles(login_roles.LoginRoleSettings())
        except login_roles.MissingPasswordError as error:
            parser.error(str(error))
        url = DbSettings().database_url.get_secret_value().replace("+psycopg://", "://", 1)
        with psycopg.connect(url, autocommit=True) as conn:
            login_roles.ensure(conn, roles)
        sys.stdout.write(f"login roles ready: {', '.join(r.name for r in roles)}\n")
    else:
        sys.stdout.write(f"{migrate.current_revision() or 'empty'}\n")


if __name__ == "__main__":
    main()
