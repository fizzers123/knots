"""The baseline connector definitions and their comparisons (CN-013, ADR 0018 section 1).

The 17 products of the mock world's wire profiles (``vibesoar_connectors_mock.remote.wire``)
without the code connectors ``cyberark``, ``entra-pim`` and ``portal`` (K3) become content:
``connectors/<id>/connector.yaml``. Version 1 of each reproduces today's ``RemoteConnector``
for its profile, byte for byte on the wire. This script:

- ``write``: writes the 17 definitions from ``wire.py`` and each mock's ``describe()``.
  Run it once; after that a definition is content and changes only through its life cycle
  (CN-020, CN-021). Format the files with Prettier afterwards (``make lint`` checks YAML)::

      uv run python scripts/connector_baseline.py write
      pnpm exec prettier --write connectors

- ``check``: every committed definition compiles, passes the guardrail suite and is the
  definition its profile describes (``profile_mismatches``)::

      uv run python scripts/connector_baseline.py check

The comparisons the equivalence test uses live here as well
(``packages/connectors-mock/tests/remote/test_content_equivalence.py``):

- ``expected_definition``: the compiled definition a profile describes, built from the
  ``plan`` types directly (not through the YAML), so the file and the profile are two
  independent constructions of one value;
- ``profile_mismatches``: the paths where a compiled definition differs from it;
- ``wire_line`` and ``log_mismatches``: the golden wire log's format (one JSON object per
  request: case, method, path, sorted query, header names, body SHA-256) and its
  comparison. Values never appear in a report: a mismatch names the case and the field.
"""

import argparse
import asyncio
import hashlib
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

import httpx

from vibesoar_connector_sdk import ConnectorDescription
from vibesoar_connector_sdk.content import DefinitionRefusedError, canonical_json, read_directory
from vibesoar_connector_sdk.plan import (
    AuthScheme,
    AuthSpec,
    CompiledDefinition,
    ConnectorPlan,
    DryRunMode,
    Envelope,
    EventsPlan,
    Filter,
    FromMapping,
    IdempotencyCarriage,
    IdempotencyKind,
    InventoryPlan,
    Limits,
    LiteralPart,
    Method,
    Paging,
    PagingStrategy,
    Placeholder,
    PointerMapping,
    RecordMapping,
    RecordTarget,
    RequestImplementation,
    RequestSpec,
    ResponseModel,
    ResponseSpec,
    SourcePlan,
    Template,
)
from vibesoar_connectors_mock.remote.client import MAX_PAGES, _describe
from vibesoar_connectors_mock.remote.wire import (
    CONNECTOR_PROFILES,
    ENTITY_ANNOTATION,
    EVENT_ANNOTATION,
    MAX_PAGE_SIZE,
    PAGE_PARAMS,
    SOURCE_PROFILES,
    TENANT_HEADER,
    TRUNCATED_ANNOTATION,
    ProductProfile,
    Resource,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import CODE_CONNECTORS, OPTIONAL_CONNECTORS, RequestEffect

ROOT: Final = Path(__file__).resolve().parents[1]
CONNECTORS: Final = ROOT / "connectors"
SLOT: Final = "api-token"
"""``wire.token_ref``: ``<id>/api-token``; the instance maps the slot to it (K9)."""
KEEP: Final = ("since", "until", "skip", "top")
"""``wire.PAGE_PARAMS`` in a fixed order: the keys a next link may carry."""
IDEMPOTENCY_HEADER: Final = "Idempotency-Key"
DRY_RUN_POINTER: Final = "/dryRun"

Role = Literal["connector", "source"]

if frozenset(KEEP) != PAGE_PARAMS:
    msg = "the next-link keys are wire.PAGE_PARAMS"
    raise RuntimeError(msg)


@dataclass(frozen=True)
class Product:
    """One baseline definition: its connector profile, its source profile, or both."""

    connector_id: str
    connector: ProductProfile | None
    source: ProductProfile | None

    def profiles(self) -> list[ProductProfile]:
        return [p for p in (self.source, self.connector) if p is not None]


def baseline_products() -> list[Product]:
    """The 17 products in the order of ``wire.CONNECTOR_PROFILES``, then the sources."""
    connectors = {p.connector_id: p for p in CONNECTOR_PROFILES}
    sources = {p.connector_id: p for p in SOURCE_PROFILES}
    ids = [*connectors, *(i for i in sources if i not in connectors)]
    return [Product(i, connectors.get(i), sources.get(i)) for i in ids if i not in CODE_CONNECTORS]


BASELINE_IDS: Final = tuple(product.connector_id for product in baseline_products())


@dataclass(frozen=True)
class Descriptions:
    """What ``RemoteConnector.describe()`` answers today, per role (the mock classes)."""

    connector: ConnectorDescription | None
    source: ConnectorDescription | None

    def manifest(self) -> ConnectorDescription:
        found = self.connector or self.source
        if found is None:
            msg = "a product has a connector or a source profile"
            raise ValueError(msg)
        return found


async def descriptions(product: Product) -> Descriptions:
    connector = await _describe(product.connector) if product.connector else None
    source = await _describe(product.source) if product.source else None
    if (
        connector
        and source
        and (connector.product, connector.capabilities)
        != (
            source.product,
            source.capabilities,
        )
    ):
        msg = "one manifest for both roles"
        raise ValueError(msg)
    return Descriptions(connector, source)


def _roles(product: Product) -> list[tuple[Role, ProductProfile | None]]:
    return [("source", product.source), ("connector", product.connector)]


_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def request_name(resource: Resource) -> str:
    """``auditLogs/signIns`` -> ``audit_logs_sign_ins``: the resource as a request name."""
    return _CAMEL.sub("_", resource.path).replace("/", "_").replace("-", "_").lower()


def _names(product: Product) -> dict[tuple[Role, str], str]:
    names: dict[tuple[Role, str], str] = {}
    for role, profile in _roles(product):
        if profile is not None:
            names[(role, "events")] = request_name(profile.events)
            names[(role, "inventory")] = request_name(profile.inventory)
    if len(set(names.values())) != len(names):
        msg = "request names are unique"
        raise ValueError(msg)
    return names


def _quoted(text: str) -> str:
    if '"' in text and "'" not in text:
        return f"'{text}'"
    return json.dumps(text)


def _envelope_yaml(envelope_list: str, envelope_next: str) -> str:
    return f"{{ list: {_quoted(envelope_list)}, next: {_quoted(envelope_next)} }}"


def _read_request_yaml(name: str, resource: Resource, *, events: bool) -> list[str]:
    query = (
        '{ since: "{{ cursor.since | iso8601 }}", top: "{{ page.size }}" }'
        if events
        else '{ top: "{{ page.size }}" }'
    )
    envelope = resource.envelope
    keep = ", ".join(KEEP)
    return [
        f"  {name}:",
        "    effect: read",
        "    method: GET",
        f"    path: /{resource.path}",
        f"    query: {query}",
        f"    response: {{ envelope: {_envelope_yaml(envelope.list_key, envelope.next_key)} }}",
        f"    paging: {{ strategy: next_link, keep: [{keep}] }} # same path only (CG3)",
    ]


EVENT_RECORD_YAML: Final = (
    "    record:",
    f"      id: /{EVENT_ANNOTATION}/id",
    f"      kind: /{EVENT_ANNOTATION}/kind",
    f"      occurredAt: /{EVENT_ANNOTATION}/occurredAt",
    f"      entityIds: /{EVENT_ANNOTATION}/entityIds",
    f'      payload: {{ from: "", drop: [/{EVENT_ANNOTATION}] }}',
)
ENTITY_RECORD_YAML: Final = (
    "    record:",
    f"      entityId: /{ENTITY_ANNOTATION}/entityId",
    f"      kind: /{ENTITY_ANNOTATION}/kind",
    f"      displayName: /{ENTITY_ANNOTATION}/displayName",
    f'      attributes: {{ from: "", drop: [/{ENTITY_ANNOTATION}] }}',
)


def _reads_yaml(names: Mapping[tuple[Role, str], str], role: Role) -> list[str]:
    return [
        "  events:",
        f"    request: {names[(role, 'events')]}",
        *EVENT_RECORD_YAML,
        "  inventory:",
        f"    request: {names[(role, 'inventory')]}",
        *ENTITY_RECORD_YAML,
    ]


def definition_yaml(product: Product, described: Descriptions) -> str:
    """``connectors/<id>/connector.yaml``, version 1: today's profile."""
    manifest = described.manifest()
    names = _names(product)
    roles = " and ".join(
        f'the {role} profile "{product.connector_id}"'
        for role, p in (("source", product.source), ("connector", product.connector))
        if p is not None
    )
    capabilities = ", ".join(c.value for c in manifest.capabilities)
    lines = [
        "# KNOTS connector definition, schema 1 (ADR 0018). Unknown keys are refused;",
        "# templates are literal text with {{ placeholders }} through code filters.",
        "# Version 1 reproduces vibesoar_connectors_mock.remote (wire.py),",
        f"# {roles}. The golden wire log",
        "# (packages/connectors-mock/tests/remote/golden/) proves it sends today's bytes.",
        "schemaVersion: 1",
        f"id: {product.connector_id}",
        f"product: {_quoted(manifest.product)}",
        f"capabilities: [{capabilities}]",
        f"auth: {{ scheme: bearer, slot: {SLOT} }} # the instance maps the slot (CG1, K9)",
        "headers:",
        f'  {TENANT_HEADER}: "{{{{ instance.tenant }}}}" # an instance attribute (CG4)',
    ]
    if product.source is not None:
        lines += [
            "source: # read by the signal intake (vibesoar_worker.signals)",
            f"  basePath: {product.source.base}",
            "  health: { request: health }",
            *_reads_yaml(names, "source"),
        ]
    connector = described.connector
    if product.connector is not None and connector is not None:
        lines += [
            "connector: # actions, queries, and the product's own events and inventory",
            f"  basePath: {product.connector.base}",
            "  health: { request: health }",
        ]
        if connector.actions:
            lines.append("  actions: # each implements an action kind (CG10); dry run native")
            lines += [f"    {spec.id}: {{ request: action }}" for spec in connector.actions]
        lines.append("  queries:")
        lines += [f"    {kind}: {{ request: query }}" for kind in connector.query_kinds]
        lines += _reads_yaml(names, "connector")
    lines += [
        "requests:",
        "  health:",
        "    effect: read",
        "    method: GET",
        "    path: /health",
        "    response: { model: health_report }",
    ]
    for role, profile in _roles(product):
        if profile is None:
            continue
        lines += _read_request_yaml(names[(role, "events")], profile.events, events=True)
        lines += _read_request_yaml(names[(role, "inventory")], profile.inventory, events=False)
    if product.connector is not None and connector is not None:
        if connector.actions:
            lines += [
                "  action:",
                "    effect: write",
                "    method: POST",
                '    path: "/actions/{{ action.id | segment }}"',
                "    body:",
                '      parameters: "{{ params | json }}"',
                '      parametersType: "{{ action.paramsType }}" # the kind\'s params model',
                f"    dryRun: {{ native: {DRY_RUN_POINTER} }} # the run's flag (K6)",
                f"    idempotency: {{ header: {IDEMPOTENCY_HEADER} }} # the engine's key (CG13)",
                "    response: { model: execution_result }",
            ]
        query = product.connector.query
        lines += [
            "  query:",
            "    effect: read # a POST: proven pure before it counts as a read (CG7)",
            "    method: POST",
            '    path: "/query/{{ query.kind | segment }}"',
            '    body: "{{ params | json }}"',
            "    response:",
            f"      envelope: {_envelope_yaml(query.list_key, query.next_key)}",
            f"      truncated: /{TRUNCATED_ANNOTATION}",
        ]
    lines.append(f"limits: {{ pageSize: {MAX_PAGE_SIZE}, maxPages: {MAX_PAGES} }} # today's client")
    return "\n".join(lines) + "\n"


def _literal(text: str) -> Template:
    return Template(parts=(LiteralPart(text=text),))


def _placeholder(*ref: str, filter_name: Filter | None = None) -> Template:
    return Template(parts=(Placeholder(ref=ref, filter=filter_name),))


def _read_spec(name: str, resource: Resource, *, events: bool) -> RequestSpec:
    query = {"top": _placeholder("page", "size")}
    if events:
        query = {"since": _placeholder("cursor", "since", filter_name=Filter.ISO8601), **query}
    return RequestSpec(
        name=name,
        effect=RequestEffect.READ,
        method=Method.GET,
        path=_literal(f"/{resource.path}"),
        query=query,
        response=ResponseSpec(
            envelope=Envelope(
                items_field=resource.envelope.list_key,
                next_link_field=resource.envelope.next_key,
            )
        ),
        paging=Paging(strategy=PagingStrategy.NEXT_LINK, keep=KEEP),
    )


def _pointer(*tokens: str) -> PointerMapping:
    return PointerMapping(pointer="".join(f"/{t}" for t in tokens))


EVENT_RECORD: Final = RecordMapping(
    target=RecordTarget.EVENT,
    fields={
        "id": _pointer(EVENT_ANNOTATION, "id"),
        "kind": _pointer(EVENT_ANNOTATION, "kind"),
        "occurredAt": _pointer(EVENT_ANNOTATION, "occurredAt"),
        "entityIds": _pointer(EVENT_ANNOTATION, "entityIds"),
        "payload": FromMapping(pointer="", drop=(f"/{EVENT_ANNOTATION}",)),
    },
)
ENTITY_RECORD: Final = RecordMapping(
    target=RecordTarget.INVENTORY_ITEM,
    fields={
        "entityId": _pointer(ENTITY_ANNOTATION, "entityId"),
        "kind": _pointer(ENTITY_ANNOTATION, "kind"),
        "displayName": _pointer(ENTITY_ANNOTATION, "displayName"),
        "attributes": FromMapping(pointer="", drop=(f"/{ENTITY_ANNOTATION}",)),
    },
)


def _action_spec() -> RequestSpec:
    return RequestSpec(
        name="action",
        effect=RequestEffect.WRITE,
        method=Method.POST,
        path=Template(
            parts=(
                LiteralPart(text="/actions/"),
                Placeholder(ref=("action", "id"), filter=Filter.SEGMENT),
            )
        ),
        body={
            "parameters": _placeholder("params", filter_name=Filter.JSON),
            "parametersType": _placeholder("action", "paramsType"),
        },
        native_dry_run_pointer=DRY_RUN_POINTER,
        idempotency=IdempotencyCarriage(kind=IdempotencyKind.HEADER, header=IDEMPOTENCY_HEADER),
        response=ResponseSpec(model=ResponseModel.EXECUTION_RESULT),
    )


def _query_spec(profile: ProductProfile) -> RequestSpec:
    return RequestSpec(
        name="query",
        effect=RequestEffect.READ,
        method=Method.POST,
        path=Template(
            parts=(
                LiteralPart(text="/query/"),
                Placeholder(ref=("query", "kind"), filter=Filter.SEGMENT),
            )
        ),
        body=_placeholder("params", filter_name=Filter.JSON),
        response=ResponseSpec(
            envelope=Envelope(
                items_field=profile.query.list_key,
                next_link_field=profile.query.next_key,
                truncated_pointer=f"/{TRUNCATED_ANNOTATION}",
            )
        ),
    )


def expected_definition(product: Product, described: Descriptions) -> CompiledDefinition:
    """The compiled definition the profile describes, from the ``plan`` types directly."""
    manifest = described.manifest()
    names = _names(product)
    requests: dict[str, RequestSpec] = {
        "health": RequestSpec(
            name="health",
            effect=RequestEffect.READ,
            method=Method.GET,
            path=_literal("/health"),
            response=ResponseSpec(model=ResponseModel.HEALTH_REPORT),
        )
    }
    source: SourcePlan | None = None
    connector: ConnectorPlan | None = None
    for role, profile in _roles(product):
        if profile is None:
            continue
        events, inventory = names[(role, "events")], names[(role, "inventory")]
        requests[events] = _read_spec(events, profile.events, events=True)
        requests[inventory] = _read_spec(inventory, profile.inventory, events=False)
    if product.source is not None:
        source = SourcePlan(
            base_path=product.source.base,
            health="health",
            events=EventsPlan(request=names[("source", "events")], record=EVENT_RECORD),
            inventory=InventoryPlan(request=names[("source", "inventory")], record=ENTITY_RECORD),
        )
    described_connector = described.connector
    if product.connector is not None and described_connector is not None:
        if described_connector.actions:
            requests["action"] = _action_spec()
        requests["query"] = _query_spec(product.connector)
        connector = ConnectorPlan(
            base_path=product.connector.base,
            health="health",
            actions={
                spec.id: RequestImplementation(request="action", dry_run_mode=DryRunMode.NATIVE)
                for spec in described_connector.actions
            },
            queries={kind: "query" for kind in described_connector.query_kinds},
            events=EventsPlan(request=names[("connector", "events")], record=EVENT_RECORD),
            inventory=InventoryPlan(
                request=names[("connector", "inventory")], record=ENTITY_RECORD
            ),
        )
    return CompiledDefinition(
        id=product.connector_id,
        product=manifest.product,
        capabilities=tuple(manifest.capabilities),
        auth=AuthSpec(scheme=AuthScheme.BEARER, slot=SLOT),
        headers={TENANT_HEADER: _placeholder("instance", "tenant")},
        requests=requests,
        source=source,
        connector=connector,
        limits=Limits(page_size=MAX_PAGE_SIZE, max_pages=MAX_PAGES),
    )


def _differences(expected: JsonValue, found: JsonValue, path: str) -> list[str]:
    if isinstance(expected, dict) and isinstance(found, dict):
        out: list[str] = []
        for key in sorted({*expected, *found}):
            where = f"{path}.{key}" if path else key
            if key not in expected or key not in found:
                out.append(where)
            else:
                out += _differences(expected[key], found[key], where)
        return out
    if isinstance(expected, list) and isinstance(found, list) and len(expected) == len(found):
        out = []
        for index, (one, other) in enumerate(zip(expected, found, strict=True)):
            out += _differences(one, other, f"{path}[{index}]")
        return out
    return [] if expected == found else [path or "<root>"]


def profile_mismatches(compiled: CompiledDefinition, expected: CompiledDefinition) -> list[str]:
    """The paths of the canonical JSON where a definition differs from its profile, and
    ``<order>`` when only the order of the canonical form differs (it never should)."""
    found = json.loads(canonical_json(compiled))
    wanted = json.loads(canonical_json(expected))
    paths = _differences(wanted, found, "")
    if not paths and canonical_json(compiled) != canonical_json(expected):
        return ["<order>"]
    return paths


def wire_entry(case: str, request: httpx.Request) -> dict[str, JsonValue]:
    """One request as the golden wire log keeps it: no header value, no body, no query
    value beyond what the request itself carries (synthetic, fictional test inputs)."""
    raw_path = request.url.raw_path.decode("ascii")
    path = raw_path.split("?", 1)[0]
    query: list[JsonValue] = [[k, v] for k, v in sorted(request.url.params.multi_items())]
    return {
        "case": case,
        "method": request.method,
        "path": path,
        "query": query,
        "headers": sorted(name.lower() for name in request.headers),
        "bodySha256": hashlib.sha256(request.content).hexdigest(),
    }


def wire_line(entry: Mapping[str, JsonValue]) -> str:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def wire_log(entries: Sequence[Mapping[str, JsonValue]]) -> str:
    return "".join(f"{wire_line(entry)}\n" for entry in entries)


def log_mismatches(expected: str, found: str) -> list[str]:
    """Where two wire logs differ: ``<case>#<n> <field>`` per differing request, never a
    value; ``<length>`` when one has more requests."""
    want = [json.loads(line) for line in expected.splitlines()]
    have = [json.loads(line) for line in found.splitlines()]
    out: list[str] = []
    for index, (one, other) in enumerate(zip(want, have, strict=False)):
        fields = sorted(k for k in {*one, *other} if one.get(k) != other.get(k))
        if fields:
            out.append(f"{one.get('case', '?')}#{index} {','.join(fields)}")
    if len(want) != len(have):
        out.append("<length>")
    return out


async def _write(root: Path) -> list[str]:
    written = []
    for product in baseline_products():
        folder = root / product.connector_id
        folder.mkdir(parents=True, exist_ok=True)
        text = definition_yaml(product, await descriptions(product))
        (folder / "connector.yaml").write_text(text, encoding="utf-8")
        written.append(product.connector_id)
    return written


def _folders(root: Path) -> list[str]:
    """The baseline's folders: every definition folder but the optional ones (LY-032)."""
    if not root.is_dir():
        return []
    return sorted(
        p.name for p in root.iterdir() if p.is_dir() and p.name not in OPTIONAL_CONNECTORS
    )


async def _check(root: Path, found: list[str]) -> list[str]:
    problems: list[str] = []
    if found != sorted(BASELINE_IDS):
        problems.append("connectors/: the folders are not the 17 baseline definitions")
    for product in baseline_products():
        try:
            compiled = read_directory(root / product.connector_id).compile().compiled
        except DefinitionRefusedError as error:
            paths = ", ".join(f"{r.path} ({r.reason.value})" for r in error.refusals)
            problems.append(f"{product.connector_id}: refused: {paths}")
            continue
        expected = expected_definition(product, await descriptions(product))
        for path in profile_mismatches(compiled, expected):
            problems.append(f"{product.connector_id}: differs from its profile at {path}")
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["write", "check"])
    parser.add_argument("--root", type=Path, default=CONNECTORS)
    args = parser.parse_args(argv)
    root: Path = args.root
    if args.command == "write":
        for connector_id in asyncio.run(_write(root)):
            sys.stdout.write(f"wrote connectors/{connector_id}/connector.yaml\n")
        return 0
    problems = asyncio.run(_check(root, _folders(root)))
    for problem in problems:
        sys.stderr.write(f"{problem}\n")
    sys.stdout.write(f"{len(BASELINE_IDS)} definitions, {len(problems)} problem(s)\n")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
