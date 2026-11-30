"""``vs-stories``: the live demo reset's commands (LV-020).

    uv run vs-stories plan [--plan var/live-plan.json]
    uv run vs-stories live [--plan var/live-plan.json] [--operators none|wait]
                           [--operator-command "..."] [--background live|off]
    uv run vs-stories wait SEC-INC-48213 [--timeout 120] [--sections endpoint,network]
    uv run vs-stories world --signals off|live

``plan`` writes the plan without touching anything. ``live`` runs it (``driver``): it
needs the database (``VIBESOAR_DATABASE_URL``, the owner, local only), the mock world
(``VIBESOAR_MOCK_WORLD_URL``, its admin token ``mock-world/admin-token`` in
``VIBESOAR_DEV_SECRETS_FILE``) and a running worker that reads the mock world.
``world`` resets the mock world's PROD tenant (inventory baseline) with its generated
signals off or on. ``wait`` returns 0 once a work item exists (and, with
``--sections``, those sections are ``ok`` and non-empty), 1 after the timeout.
"""

import argparse
import asyncio
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE
from vibesoar_connectors_mock.remote import DEFAULT_WORLD_URL
from vibesoar_contracts.enums import ContextSectionKind
from vibesoar_db.seed.demo.live import handover_definitions, live_items
from vibesoar_db.settings import DbSettings
from vibesoar_demo_stories.catalog import load_stories
from vibesoar_demo_stories.checks import has_data
from vibesoar_demo_stories.live.adapters import HttpWorld, SqlStore
from vibesoar_demo_stories.live.driver import (
    CommandOperators,
    Driver,
    DriverSettings,
    LiveError,
    NoOperators,
    Operators,
    WaitingOperators,
)
from vibesoar_demo_stories.live.plan import (
    Background,
    LivePlan,
    OperatorMode,
    build_plan,
    plan_json,
)

DEFAULT_PLAN = Path("var/live-plan.json")
DEFAULT_REALM = Path("infra/keycloak/import/vibesoar-realm.json")


class WorldSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    mock_world_url: str = DEFAULT_WORLD_URL
    dev_secrets_file: Path = DEV_SECRETS_FILE


def realm_logins(path: Path) -> frozenset[str] | None:
    """Usernames of the realm export, or ``None`` when it cannot be read."""
    try:
        users = json.loads(path.read_text(encoding="utf-8")).get("users", [])
    except (OSError, ValueError):
        return None
    return frozenset(str(u["username"]) for u in users if isinstance(u, dict) and "username" in u)


def read_plan(path: Path) -> LivePlan | None:
    try:
        return LivePlan.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValidationError):
        return None


def new_plan(
    path: Path,
    realm: Path,
    *,
    operator_mode: OperatorMode = "none",
    background: Background = "live",
    reuse_starts: bool = False,
) -> LivePlan:
    now = datetime.now(UTC)
    stories = load_stories()
    earlier = read_plan(path) if reuse_starts else None
    starts = (
        {i.story_id: i.start for i in earlier.items if i.story_id and i.start}
        if earlier is not None
        else None
    )
    plan = build_plan(
        stories,
        live_items(),
        end=now,
        now=now,
        logins=realm_logins(realm),
        starts=starts,
        handovers=handover_definitions(),
        operator_mode=operator_mode,
        background=background,
    )
    if earlier is not None:
        created = {i.seed_ticket_id: i.created_ticket_id for i in earlier.items}
        for item in plan.items:
            if item.kind == "operator-extra" and item.ticket_id is None:
                item.created_ticket_id = created.get(item.seed_ticket_id)
    return plan


def _operators(args: argparse.Namespace) -> Operators:
    if args.operator_command:
        return CommandOperators(args.operator_command)
    if args.operators == "wait":
        return WaitingOperators()
    return NoOperators()


async def _live(args: argparse.Namespace) -> int:
    """A re-run on a database that already holds live work items plants the same world at
    the same times; a fresh database gets a fresh schedule ending now."""
    settings = WorldSettings()
    store = SqlStore(DbSettings().database_url.get_secret_value())
    world = HttpWorld(settings.mock_world_url, DevFileSecretsProvider(settings.dev_secrets_file))
    try:
        stories = load_stories()
        await world.check_planters([s.id for s in stories])
        live_exists = await store.highest_number() >= 48213
        operators = _operators(args)
        plan = new_plan(
            args.plan,
            args.realm,
            operator_mode=operators.mode,
            background=args.background,
            reuse_starts=live_exists,
        )
        driver = Driver(
            plan=plan,
            plan_path=args.plan,
            world=world,
            store=store,
            stories={s.id: s for s in stories},
            operators=operators,
            settings=DriverSettings(
                ticket_timeout=args.ticket_timeout,
                section_timeout=args.section_timeout,
                operator_timeout=args.operator_timeout,
            ),
        )
        done = await driver.run()
    except LiveError as error:
        sys.stderr.write(f"vs-stories: {error}\n")
        return 1
    finally:
        await world.aclose()
        await store.aclose()
    waiting = [i.seed_ticket_id for i in done.items if i.status == "waiting-operator"]
    verified = sum(1 for i in done.items if i.status == "verified")
    sys.stdout.write(
        f"Live plan {args.plan}: {verified} verified, {len(waiting)} waiting for operators\n"
    )
    if done.missing_logins:
        sys.stdout.write(f"No realm login yet for: {', '.join(done.missing_logins)}\n")
    return 0


async def _world(args: argparse.Namespace) -> int:
    settings = WorldSettings()
    world = HttpWorld(settings.mock_world_url, DevFileSecretsProvider(settings.dev_secrets_file))
    try:
        await world.check_planters([s.id for s in load_stories()])
        await world.reset(args.signals)
    except LiveError as error:
        sys.stderr.write(f"vs-stories: {error}\n")
        return 1
    finally:
        await world.aclose()
    sys.stdout.write(f"Mock world PROD reset: inventory baseline, signals {args.signals}\n")
    return 0


async def _wait(args: argparse.Namespace) -> int:
    store = SqlStore(DbSettings().database_url.get_secret_value())
    kinds = [ContextSectionKind(k) for k in args.sections.split(",") if k] if args.sections else []
    waited = 0.0
    try:
        while True:
            if await store.ticket(args.ticket) is not None:
                found = await store.sections(args.ticket) if kinds else {}
                if all(
                    k in found and found[k].status == "ok" and has_data(k, found[k].data)
                    for k in kinds
                ):
                    sys.stdout.write(f"{args.ticket} is there\n")
                    return 0
            if waited >= args.timeout:
                sys.stderr.write(f"vs-stories: {args.ticket} not there after {args.timeout} s\n")
                return 1
            await asyncio.sleep(args.poll)
            waited += args.poll
    except LiveError as error:
        sys.stderr.write(f"vs-stories: {error}\n")
        return 2
    finally:
        await store.aclose()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vs-stories", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan", help="write the live plan without running it")
    run = commands.add_parser("live", help="plant the stories in order and verify them")
    for sub in (plan, run):
        sub.add_argument("--plan", type=Path, default=DEFAULT_PLAN)
        sub.add_argument("--realm", type=Path, default=DEFAULT_REALM)
        sub.add_argument("--background", choices=("live", "off"), default="live")
    run.add_argument("--operators", choices=("none", "wait"), default="none")
    run.add_argument("--operator-command", default="")
    run.add_argument("--ticket-timeout", type=float, default=180.0)
    run.add_argument("--section-timeout", type=float, default=240.0)
    run.add_argument("--operator-timeout", type=float, default=900.0)
    wait = commands.add_parser("wait", help="wait until a work item (and its sections) exist")
    wait.add_argument("ticket")
    wait.add_argument("--timeout", type=float, default=120.0)
    wait.add_argument("--poll", type=float, default=2.0)
    wait.add_argument("--sections", default="")
    world = commands.add_parser("world", help="reset the mock world's PROD tenant")
    world.add_argument("--signals", choices=("off", "live"), required=True)
    args = parser.parse_args(argv)
    try:
        match args.command:
            case "plan":
                written = new_plan(args.plan, args.realm, background=args.background)
                args.plan.parent.mkdir(parents=True, exist_ok=True)
                args.plan.write_text(plan_json(written), encoding="utf-8")
                sys.stdout.write(f"{args.plan}: {len(written.items)} items\n")
                return 0
            case "live":
                return asyncio.run(_live(args))
            case "world":
                return asyncio.run(_world(args))
            case _:
                return asyncio.run(_wait(args))
    except LiveError as error:
        sys.stderr.write(f"vs-stories: {error}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
