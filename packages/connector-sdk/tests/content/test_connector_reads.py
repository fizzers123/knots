"""An action product's own events and inventory: ``connector.events`` and
``connector.inventory`` (CN-013's contract change).

Today's 13 action and context products also serve ``fetch_events`` and ``fetch_inventory``
at their own base path (VS-020 detection, the inventory sync, UEBA, the firewall), and
``defender-office`` has a second base path as a signal source. So the connector block reads
events and inventory exactly like a source block: same mapping, same input roots (CG4),
read mode (CG7) and the structural diff.
"""

from typing import Protocol

import pytest

from vibesoar_connector_sdk.content import (
    DefinitionRefusedError,
    RefusalReason,
    compile_definition,
    structural_diff,
)
from vibesoar_connector_sdk.plan import EventsPlan, InventoryPlan
from vibesoar_contracts.connector_content import ConnectorDiffArea


class Variant(Protocol):
    def __call__(self, name: str, *replacements: str) -> bytes: ...


MDE = "defender-endpoint-v1"
QUERIES_END = "    indicators: { request: query }\n"
READS = """  events:
    request: alerts_feed
    record:
      id: /@knots.event/id
      kind: /@knots.event/kind
      occurredAt: /@knots.event/occurredAt
      entityIds: /@knots.event/entityIds
      payload: { from: "", drop: [/@knots.event] }
  inventory:
    request: machines
    record:
      entityId: /@knots.entity/entityId
      kind: /@knots.entity/kind
      displayName: /@knots.entity/displayName
      attributes: { from: "", drop: [/@knots.entity] }
"""
REQUESTS = "requests:\n"
READ_REQUESTS = """requests:
  alerts_feed:
    effect: read
    method: GET
    path: /alerts
    query: { since: "{{ cursor.since | iso8601 }}", top: "{{ page.size }}" }
    response: { envelope: { list: value, next: "@odata.nextLink" } }
    paging: { strategy: next_link, keep: [since, until, skip, top] }
  machines:
    effect: read
    method: GET
    path: /machines
    query: { top: "{{ page.size }}" }
    response: { envelope: { list: value, next: "@odata.nextLink" } }
    paging: { strategy: next_link, keep: [since, until, skip, top] }
"""


def with_reads(variant: Variant, *replacements: str) -> bytes:
    return variant(MDE, QUERIES_END, QUERIES_END + READS, REQUESTS, READ_REQUESTS, *replacements)


def refusals(data: bytes) -> set[tuple[str, RefusalReason]]:
    with pytest.raises(DefinitionRefusedError) as caught:
        compile_definition(data)
    return caught.value.reasons()


def test_a_connector_block_reads_its_own_events_and_inventory(variant: Variant) -> None:
    compiled = compile_definition(with_reads(variant)).compiled
    plan = compiled.connector
    assert plan is not None
    assert isinstance(plan.events, EventsPlan)
    assert isinstance(plan.inventory, InventoryPlan)
    assert (plan.events.request, plan.inventory.request) == ("alerts_feed", "machines")
    assert {"alerts_feed", "machines"} <= set(plan.request_names())
    assert compiled.source is None


def test_an_undeclared_read_request_is_refused_with_its_path(variant: Variant) -> None:
    data = with_reads(variant, "    request: machines\n", "    request: nowhere\n")
    found = refusals(data)
    assert ("connector.inventory.request", RefusalReason.REQUEST_NOT_DECLARED) in found


def test_an_unreferenced_read_request_is_unused(variant: Variant) -> None:
    the_requests_without_the_blocks_reads = variant(MDE, REQUESTS, READ_REQUESTS)
    found = refusals(the_requests_without_the_blocks_reads)
    assert ("requests.alerts_feed", RefusalReason.REQUEST_UNUSED) in found
    assert ("requests.machines", RefusalReason.REQUEST_UNUSED) in found


def test_a_write_in_the_connectors_read_position_is_refused(variant: Variant) -> None:
    data = with_reads(
        variant,
        "  machines:\n    effect: read\n",
        "  machines:\n    effect: write\n    idempotency: none\n",
    )
    found = refusals(data)
    assert ("connector.inventory.request", RefusalReason.WRITE_IN_READ_POSITION) in found


def test_the_inputs_of_an_events_request_are_checked_in_the_connector_block(
    variant: Variant,
) -> None:
    data = with_reads(variant, "{{ cursor.since | iso8601 }}", "{{ query.kind }}")
    found = refusals(data)
    assert any(reason is RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED for _p, reason in found)


def test_the_diff_shows_a_changed_connector_mapping_as_a_read_change(variant: Variant) -> None:
    before = compile_definition(with_reads(variant)).compiled
    after = compile_definition(
        with_reads(
            variant,
            "      displayName: /@knots.entity/displayName\n",
            "      displayName: /name\n",
        )
    ).compiled
    diff = structural_diff(before, after)
    assert diff.reads_changed
    assert not diff.actions_changed
    assert not diff.owner_approval_required
    (mapping,) = [
        line for line in diff.lines if line.path == "connector.inventory.record.displayName"
    ]
    assert mapping.area is ConnectorDiffArea.MAPPING
    removed = structural_diff(before, compile_definition(variant(MDE)).compiled)
    assert removed.reads_changed
    assert any(line.path == "connector.events.request" for line in removed.lines)
