import ast
from functools import cache
from typing import Final

from lint_repository import ROOT

from vibesoar_lint import outbox
from vibesoar_lint.catalog_rules import VL_8
from vibesoar_lint.findings import Finding
from vibesoar_lint.repository import Loader, python_paths

ROUTES: Final = outbox.ROUTES_PATH
EVENTS: Final = "apps/api/src/vibesoar_api/kernel/events.py"
WIDGETS: Final = "apps/api/src/vibesoar_api/widgets/routes.py"
STORE: Final = "apps/api/src/vibesoar_api/widgets/store.py"
EVENTS_SOURCE: Final = (
    "from vibesoar_db.models import OutboxEvent\n"
    "def emit(session, **fields) -> None:\n    session.add(OutboxEvent(**fields))\n"
)
WIDGET_HEADER: Final = (
    "from vibesoar_api.kernel.events import emit\n"
    "from vibesoar_api.widgets.store import WidgetStore, load_widget\n"
)
STORE_SOURCE: Final = (
    "from typing import Protocol\n"
    "from vibesoar_api.kernel.events import emit\n"
    "async def load_widget(session, widget_id):\n    return None\n"
    "class WidgetStore(Protocol):\n    async def close(self, widget_id) -> None: ...\n"
    "class DbWidgetStore:\n"
    "    async def close(self, widget_id) -> None:\n"
    "        emit(self.session, event_type='widget.closed')\n"
)


PASSIVE: Final = "    return None\n"


def routes(*entries: tuple[str, str], read_only: str = "POST") -> str:
    listed = tuple((name, read_only) for name in outbox.READ_ONLY_ROUTES)
    calls = "".join(
        f'    _r("{name}", "{method}", "/w", "s", "t", None),\n'
        for name, method in (*entries, *listed)
    )
    return f"ROUTES = (\n{calls})\n"


def previews(body: str) -> str:
    return "".join(
        f'@contract_route(router, "{name}")\nasync def handler_{index}(session) -> None:\n{body}'
        for index, name in enumerate(outbox.READ_ONLY_ROUTES)
    )


def run(route_source: str, widgets: str, preview_body: str = PASSIVE) -> list[Finding]:
    texts = {
        ROUTES: route_source,
        EVENTS: EVENTS_SOURCE,
        WIDGETS: WIDGET_HEADER + widgets,
        STORE: STORE_SOURCE,
        "apps/api/src/vibesoar_api/widgets/previews.py": (
            "from sqlalchemy import insert, text\n" + WIDGET_HEADER + previews(preview_body)
        ),
    }
    trees = {path: ast.parse(text) for path, text in texts.items()}
    return outbox.outbox_findings(sorted(trees), trees.__getitem__)


def messages(found: list[Finding]) -> list[str]:
    return [finding.message for finding in found]


def test_the_bad_example_writes_no_event() -> None:
    [bad] = VL_8.bad
    found = run(routes(("closeWidget", "POST")), bad.text)
    assert [(f.path, f.line) for f in found] == [(ROUTES, 2)]
    assert "reaches no `OutboxEvent`" in found[0].message


def test_the_good_example_emits_the_event() -> None:
    [good] = VL_8.good
    assert run(routes(("closeWidget", "POST")), good.text) == []


def test_an_event_through_a_store_method_counts() -> None:
    widgets = (
        '@contract_route(router, "closeWidget")\n'
        "async def close_widget(store: WidgetStore, widget_id: str) -> None:\n"
        "    await store.close(widget_id)\n"
    )
    assert run(routes(("closeWidget", "POST")), widgets) == []


def test_a_read_and_a_route_without_handler() -> None:
    found = run(routes(("listWidgets", "GET"), ("deleteWidget", "DELETE")), "")
    assert messages(found) == [
        "`deleteWidget` (DELETE) has no handler in the API that VL-8 can find"
    ]


def test_a_listed_read_only_route_that_changes_nothing_passes() -> None:
    assert run(routes(), "", "    return await load_widget(session, 'w')\n") == []


def test_a_listed_read_only_route_cannot_hide_an_event_or_a_write() -> None:
    for body in (
        "    emit(session, event_type='widget.previewed')\n",
        "    session.add(Widget())\n",
        "    await session.execute(insert(Widget).values(x=1))\n",
        "    await session.execute(text('UPDATE widgets SET x = 1'))\n",
        "    await session.merge(Widget())\n",
    ):
        found = run(routes(), "", body)
        assert len(found) == len(outbox.READ_ONLY_ROUTES), body
        assert all("listed as read-only" in message for message in messages(found)), body


def test_a_stale_read_only_name_is_a_finding() -> None:
    found = run(routes(read_only="GET"), "")
    stale = [m for m in messages(found) if "take it off the list" in m]
    assert len(stale) == len(outbox.READ_ONLY_ROUTES)
    assert run(routes(), "") == []


def test_every_changing_route_of_the_contract_reaches_the_outbox() -> None:
    paths = python_paths(ROOT)
    assert outbox.outbox_findings(paths, cache(Loader(ROOT))) == []
    contract = outbox.contract_routes(ast.parse((ROOT / ROUTES).read_bytes()))
    assert len([route for route in contract if route.method != outbox.READ_METHOD]) > 150
