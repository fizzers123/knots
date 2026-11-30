"""The static guardrail suite (ADR 0018 section 6, CN-011).

One function per static guardrail, each on a ``CompiledDefinition``, so the compiler
(after it built the value) and every process that loads a compiled value
(``verify_compiled``) run exactly the same checks. Each returns the refusals it found,
with the schema path of the document and a reason code of ``RefusalReason``:

- CG1 ``check_auth``: schemes, slots, the API key header, no credential in a query;
- CG3 ``check_paths``: base paths and path templates (traversal, encoding, characters,
  ``segment`` on whole segments);
- CG4 ``check_inputs``: placeholder roots by position, declared params, instance
  attributes, params fields of the kind, the header allowlist and header values;
- CG5 ``check_limits``: page size, pages, timeouts at or below the code ceilings;
- CG7 ``check_read_mode``: writes in read positions, native dry runs; and
  ``purity_required``, the non-``GET`` reads and native dry runs needing the proof;
- CG10 ``check_contract``: known kinds within their floors and ceilings;
- CG19 ``check_tier0``: ``tier0`` kinds and code-only connectors.

The full table with every refusal is in ``README.md``. ``run_guardrails`` runs them all,
in this order.
"""

import functools
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from enum import StrEnum

from pydantic import BaseModel

from vibesoar_connector_sdk.content.refusals import (
    Guardrail,
    Refusal,
    RefusalReason,
    schema_path,
)
from vibesoar_connector_sdk.content.statements import check_statement
from vibesoar_connector_sdk.kinds import (
    ACTION_KINDS,
    MAX_TIMEOUT_SECONDS,
    QUERY_KINDS,
    QUERY_NAMESPACES,
    TIER0_NAMESPACES,
    ActionKind,
    QueryKind,
)
from vibesoar_connector_sdk.plan import (
    MAX_PAGE_SIZE,
    MAX_PAGES,
    MAX_REQUESTS,
    TAXII_STATUS_ACTION,
    TAXII_STATUS_QUERY,
    AuthScheme,
    CompiledDefinition,
    ConnectorPlan,
    Effect,
    EventsPlan,
    Filter,
    ForEachImplementation,
    InventoryPlan,
    LiteralPart,
    MediaType,
    Method,
    PagingStrategy,
    Placeholder,
    RequestSpec,
    ResponseModel,
    ScriptImplementation,
    SourcePlan,
    Template,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import CODE_CONNECTORS, DryRunMode, risk_rank

ALLOWED_SCHEMES = frozenset(AuthScheme)
"""CG1: ``bearer``, ``oauth2_client_credentials``, ``api_key_header``. Never a key in a URL."""
INSTANCE_ATTRIBUTES = frozenset({"tenant", "region", "organization"})
"""CG4: the non-secret attributes of a connector instance a template may name."""
INSTANCE_PATH_ATTRIBUTES = frozenset({"readCollections"})
"""CG4 (AN-038): the instance attributes a request **path** may name besides those, each
as one segment (``| segment``): ``readCollections``, the TAXII collection the instance
reads (ADR 0030 CT1), so one definition reads any server's collection. A closed list,
never in a query, a body, a statement or a header. At render the broker refuses a value
that is not one plain segment (``broker.render``, ``path_refused``)."""
MEDIA_TYPES = frozenset(
    {"application/json", "application/json; charset=utf-8", "application/scim+json"}
)
"""CG4: the values content may give ``Accept`` and ``Content-Type``."""
IDEMPOTENCY_HEADER = "Idempotency-Key"

_CONTENT_HEADER = re.compile(r"^X-[A-Za-z0-9-]{1,64}$")
_FIXED_HEADERS = frozenset({"accept", "content-type"})
_DENIED_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "host",
        "forwarded",
        "idempotency-key",
        "x-real-ip",
        "x-client-ip",
        "x-host",
        "x-http-method",
        "x-http-method-override",
        "x-method-override",
        "x-original-url",
        "x-rewrite-url",
        "x-csrf-token",
        "x-xsrf-token",
    }
)
_DENIED_PREFIXES = ("proxy-", "x-forwarded-", "x-original-", "x-envoy-", "x-amz-", "x-ms-client-")
_CREDENTIAL_KEYS = frozenset(
    {
        "apikey",
        "apikeys",
        "key",
        "token",
        "accesstoken",
        "authtoken",
        "idtoken",
        "refreshtoken",
        "clientsecret",
        "secret",
        "password",
        "passwd",
        "auth",
        "authorization",
        "bearer",
        "sig",
        "signature",
        "credential",
        "credentials",
    }
)
_TOP_LEVEL = 2
"""``forEach: params.<list>``: a list at the top level of the kind's params."""
_SLOT = re.compile(r"^[a-z][a-z0-9-]{1,63}$")
_BASE_PATH = re.compile(r"^(/[A-Za-z0-9._~-]+)*$")
_PATH_CHARS = re.compile(r"^[A-Za-z0-9._~!$'()*+,;=:/-]*$")


class Use(StrEnum):
    """Where a named request is sent from; decides which placeholder roots it may carry."""

    HEALTH = "health"
    EVENTS = "events"
    INVENTORY = "inventory"
    QUERY = "query"
    ACTION = "action"
    FOR_EACH = "for_each"
    SCRIPT = "script"


_ROOTS_BY_USE: dict[Use, frozenset[str]] = {
    Use.HEALTH: frozenset({"instance"}),
    Use.EVENTS: frozenset({"cursor", "page", "instance"}),
    Use.INVENTORY: frozenset({"cursor", "page", "instance"}),
    Use.QUERY: frozenset({"params", "page", "query", "instance"}),
    Use.ACTION: frozenset({"params", "action", "instance"}),
    Use.FOR_EACH: frozenset({"params", "item", "action", "instance"}),
    Use.SCRIPT: frozenset({"action", "instance"}),
}
"""CG4: the input roots per use. A script's request also carries its declared params."""
_READ_USES = frozenset({Use.HEALTH, Use.EVENTS, Use.INVENTORY, Use.QUERY})


@dataclass(frozen=True, slots=True)
class RequestUse:
    use: Use
    owner: str | None = None
    """The action id or the query kind name."""
    path: str = ""
    """Where the document names the request."""


@dataclass(frozen=True)
class KindRegistry:
    """The kinds a definition is checked against (code, ``vibesoar_connector_sdk.kinds``)."""

    actions: Mapping[str, ActionKind] = field(default_factory=lambda: ACTION_KINDS)
    queries: Mapping[str, QueryKind] = field(default_factory=lambda: QUERY_KINDS)


DEFAULT_KINDS = KindRegistry()


@dataclass(frozen=True)
class PurityRequirements:
    """CG7: what needs the purity proof in a TEST tenant before it counts as a read."""

    non_get_reads: tuple[str, ...] = ()
    native_dry_runs: tuple[str, ...] = ()

    @property
    def any(self) -> bool:
        return bool(self.non_get_reads or self.native_dry_runs)


def request_uses(compiled: CompiledDefinition) -> dict[str, list[RequestUse]]:
    """Every request name with the places that send it."""
    uses: dict[str, list[RequestUse]] = {name: [] for name in compiled.requests}

    def add(name: str, use: RequestUse) -> None:
        uses.setdefault(name, []).append(use)

    def add_reads(block: str, events: EventsPlan | None, inventory: InventoryPlan | None) -> None:
        if events is not None:
            path = schema_path(block, "events", "request")
            add(events.request, RequestUse(Use.EVENTS, None, path))
        if inventory is not None:
            path = schema_path(block, "inventory", "request")
            add(inventory.request, RequestUse(Use.INVENTORY, None, path))

    if compiled.source is not None:
        source = compiled.source
        add(source.health, RequestUse(Use.HEALTH, None, "source.health.request"))
        add_reads("source", source.events, source.inventory)
    if compiled.connector is not None:
        connector = compiled.connector
        if connector.health is not None:
            add(connector.health, RequestUse(Use.HEALTH, None, "connector.health.request"))
        add_reads("connector", connector.events, connector.inventory)
        for action_id, implementation in connector.actions.items():
            base = ("connector", "actions", action_id)
            if isinstance(implementation, ScriptImplementation):
                for index, name in enumerate(implementation.uses):
                    add(name, RequestUse(Use.SCRIPT, action_id, schema_path(*base, "uses", index)))
            elif isinstance(implementation, ForEachImplementation):
                path = schema_path(*base, "request")
                add(implementation.request, RequestUse(Use.FOR_EACH, action_id, path))
            else:
                path = schema_path(*base, "request")
                add(implementation.request, RequestUse(Use.ACTION, action_id, path))
        for name, request in connector.queries.items():
            path = schema_path("connector", "queries", name, "request")
            add(request, RequestUse(Use.QUERY, name, path))
    return uses


def resolve_query_kind(
    compiled: CompiledDefinition, name: str, kinds: KindRegistry = DEFAULT_KINDS
) -> QueryKind | RefusalReason:
    """The query kind a definition's query ``name`` implements. The name alone is not
    unique (``user``: Active Directory and Entra ID), so several candidates are narrowed to
    the namespaces of the definition's own actions (without actions: ``QUERY_NAMESPACES``
    of its id, a requests notebook's); exactly one must remain."""
    candidates = [kind for kind in kinds.queries.values() if kind.name == name]
    if not candidates:
        return RefusalReason.UNKNOWN_KIND
    if len(candidates) > 1:
        actions = compiled.connector.actions if compiled.connector else {}
        namespaces = {action_id.split(".", 1)[0] for action_id in actions}
        if not namespaces:
            namespaces = set(QUERY_NAMESPACES.get(compiled.id, frozenset()))
        candidates = [kind for kind in candidates if kind.namespace in namespaces]
    if len(candidates) != 1:
        return RefusalReason.QUERY_KIND_AMBIGUOUS
    return candidates[0]


@functools.cache
def _properties(model: type[BaseModel]) -> Mapping[str, JsonValue]:
    schema = model.model_json_schema(by_alias=True, mode="validation")
    properties = schema.get("properties")
    return properties if isinstance(properties, dict) else {}


def _is_list(schema: JsonValue) -> bool:
    if not isinstance(schema, dict):
        return False
    if schema.get("type") == "array":
        return True
    options = schema.get("anyOf") or schema.get("oneOf") or []
    return isinstance(options, list) and any(_is_list(option) for option in options)


def header_name_allowed(name: str, *, reserved: frozenset[str] = frozenset()) -> bool:
    """CG4: ``X-*``, ``Accept`` or ``Content-Type``; never ``Authorization``, ``Cookie``,
    ``Host``, ``Proxy-*``, ``Forwarded``, ``X-Forwarded-*``, a method override, the
    idempotency header or the auth scheme's header."""
    lower = name.lower()
    if lower in _DENIED_HEADERS or lower in reserved or lower.startswith(_DENIED_PREFIXES):
        return False
    return lower in _FIXED_HEADERS or _CONTENT_HEADER.match(name) is not None


def _carriage_header_allowed(name: str) -> bool:
    lower = name.lower()
    if lower == IDEMPOTENCY_HEADER.lower():
        return True
    return header_name_allowed(name) and lower not in _FIXED_HEADERS


def _auth_header_allowed(name: str) -> bool:
    """CG1: the API key goes into an ``X-*`` header of its own, never a standard one."""
    return header_name_allowed(name) and name.lower() not in _FIXED_HEADERS


def credential_key(key: str) -> bool:
    """CG1: a query key that would carry a credential in a URL (``api_key``, ``token``)."""
    return re.sub(r"[^a-z]", "", key.lower()) in _CREDENTIAL_KEYS


def _templates(request: RequestSpec) -> Iterator[tuple[str, str, Template]]:
    """``(position, path, template)`` of every template of a request but its headers. A
    body value that is a fixed list of strings yields each item as literal text."""
    base = ("requests", request.name)
    yield "path", schema_path(*base, "path"), request.path
    for key, template in request.query.items():
        yield "query", schema_path(*base, "query", key), template
    if isinstance(request.body, Template):
        yield "body", schema_path(*base, "body"), request.body
    elif request.body is not None:
        for key, value in request.body.items():
            if isinstance(value, Template):
                yield "body", schema_path(*base, "body", key), value
            else:
                for index, item in enumerate(value.items):
                    yield "body", schema_path(*base, "body", key, index), Template.literal(item)
    for statement_name, statement in request.statements.items():
        for param_name, param in statement.parameters.items():
            path = schema_path(*base, "statements", statement_name, "parameters", param_name)
            yield "statement", f"{path}.value", param.value


def _reserved_headers(compiled: CompiledDefinition) -> frozenset[str]:
    reserved = {
        request.idempotency.header.lower()
        for request in compiled.requests.values()
        if request.idempotency.header is not None
    }
    if compiled.auth.header is not None:
        reserved.add(compiled.auth.header.lower())
    return frozenset(reserved)


def check_auth(compiled: CompiledDefinition, kinds: KindRegistry = DEFAULT_KINDS) -> list[Refusal]:
    """CG1: secrets only through the provider."""
    del kinds
    found: list[Refusal] = []
    auth = compiled.auth
    if auth.scheme not in ALLOWED_SCHEMES:
        found.append(Refusal("auth.scheme", RefusalReason.AUTH_SCHEME_NOT_ALLOWED, Guardrail.CG1))
    if not _SLOT.match(auth.slot):
        found.append(Refusal("auth.slot", RefusalReason.SLOT_INVALID, Guardrail.CG1))
    if auth.header is not None and not _auth_header_allowed(auth.header):
        found.append(Refusal("auth.header", RefusalReason.AUTH_HEADER_NOT_ALLOWED, Guardrail.CG1))
    for name, request in compiled.requests.items():
        for key in request.query:
            if credential_key(key):
                path = schema_path("requests", name, "query", key)
                found.append(Refusal(path, RefusalReason.CREDENTIAL_IN_QUERY, Guardrail.CG1))
    return found


def base_path_allowed(path: str) -> bool:
    return bool(_BASE_PATH.match(path)) and not any(
        segment in {".", ".."} for segment in path.split("/")
    )


def path_template_refusal(template: Template) -> RefusalReason | None:
    """CG3 on one path template: the first reason it is refused, or ``None``."""
    parts = template.parts
    for index, part in enumerate(parts):
        if isinstance(part, Placeholder):
            if part.filter is not Filter.SEGMENT:
                return RefusalReason.PATH_PLACEHOLDER_WITHOUT_SEGMENT
            before = parts[index - 1] if index > 0 else None
            after = parts[index + 1] if index + 1 < len(parts) else None
            if not (isinstance(before, LiteralPart) and before.text.endswith("/")) or not (
                after is None or (isinstance(after, LiteralPart) and after.text.startswith("/"))
            ):
                return RefusalReason.PATH_PLACEHOLDER_NOT_SEGMENT
    text = "".join(part.text if isinstance(part, LiteralPart) else "x" for part in parts)
    if "%" in text:
        return RefusalReason.PATH_ENCODED
    if not text.startswith("/") or "//" in text:
        return RefusalReason.PATH_TRAVERSAL
    if any(segment in {".", ".."} for segment in text.split("/")):
        return RefusalReason.PATH_TRAVERSAL
    if not _PATH_CHARS.match(text) or "://" in text:
        return RefusalReason.PATH_CHARACTER_NOT_ALLOWED
    return None


def check_paths(compiled: CompiledDefinition, kinds: KindRegistry = DEFAULT_KINDS) -> list[Refusal]:
    """CG3: paths stay below the base path."""
    del kinds
    found: list[Refusal] = []
    blocks = (("source", compiled.source), ("connector", compiled.connector))
    for block_name, block in blocks:
        if block is not None and not base_path_allowed(block.base_path):
            path = schema_path(block_name, "basePath")
            found.append(Refusal(path, RefusalReason.BASE_PATH_INVALID, Guardrail.CG3))
    for name, request in compiled.requests.items():
        reason = path_template_refusal(request.path)
        if reason is not None:
            found.append(Refusal(schema_path("requests", name, "path"), reason, Guardrail.CG3))
    return found


def _header_refusals(
    path: str, name: str, template: Template, reserved: frozenset[str]
) -> list[Refusal]:
    if not header_name_allowed(name, reserved=reserved):
        return [Refusal(path, RefusalReason.HEADER_NOT_ALLOWED, Guardrail.CG4)]
    value_refused = Refusal(path, RefusalReason.HEADER_VALUE_NOT_ALLOWED, Guardrail.CG4)
    if name.lower() in _FIXED_HEADERS:
        literal = template.source() if not template.placeholders() else None
        return [] if literal in MEDIA_TYPES else [value_refused]
    if any(p.root != "instance" for p in template.placeholders()):
        return [value_refused]
    if any(p.ref[1] not in INSTANCE_ATTRIBUTES for p in template.placeholders()):
        return [Refusal(path, RefusalReason.INSTANCE_ATTRIBUTE_UNKNOWN, Guardrail.CG4)]
    if any(not (text.isascii() and text.isprintable()) for text in template.literals()):
        return [value_refused]
    return []


def _kind_params(
    compiled: CompiledDefinition, use: RequestUse, kinds: KindRegistry
) -> Mapping[str, JsonValue] | None:
    """The params properties of the kind behind a use, or ``None`` when unknown."""
    if use.owner is None:
        return None
    if use.use is Use.QUERY:
        kind = resolve_query_kind(compiled, use.owner, kinds)
        return _properties(kind.params_model) if isinstance(kind, QueryKind) else None
    action = kinds.actions.get(use.owner)
    return _properties(action.params_model) if action is not None else None


def _instance_attribute_allowed(placeholder: Placeholder, position: str) -> bool:
    """CG4: ``instance.<name>`` of :data:`INSTANCE_ATTRIBUTES` anywhere, one of
    :data:`INSTANCE_PATH_ATTRIBUTES` only as one segment of a request path."""
    name = placeholder.ref[1]
    if name in INSTANCE_ATTRIBUTES:
        return True
    return (
        name in INSTANCE_PATH_ATTRIBUTES
        and position == "path"
        and placeholder.filter is Filter.SEGMENT
    )


def _placeholder_refusal(
    compiled: CompiledDefinition,
    request: RequestSpec,
    placeholder: Placeholder,
    uses: list[RequestUse],
    kinds: KindRegistry,
    position: str,
) -> RefusalReason | None:
    root = placeholder.root
    if not placeholder.is_input_root:
        if root not in request.params:
            return RefusalReason.PLACEHOLDER_NOT_DECLARED
        if any(use.use is not Use.SCRIPT for use in uses):
            return RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED
        return None
    if any(root not in _ROOTS_BY_USE[use.use] for use in uses):
        return RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED
    if root == "instance" and not _instance_attribute_allowed(placeholder, position):
        return RefusalReason.INSTANCE_ATTRIBUTE_UNKNOWN
    if root == "params" and len(placeholder.ref) > 1:
        for use in uses:
            properties = _kind_params(compiled, use, kinds)
            if properties is not None and placeholder.ref[1] not in properties:
                return RefusalReason.PARAMS_FIELD_UNKNOWN
    return None


def check_inputs(
    compiled: CompiledDefinition, kinds: KindRegistry = DEFAULT_KINDS
) -> list[Refusal]:
    """CG4: a request carries only its inputs; headers are bounded."""
    found: list[Refusal] = []
    reserved = _reserved_headers(compiled)
    for name, template in compiled.headers.items():
        found += _header_refusals(schema_path("headers", name), name, template, reserved)
    all_uses = request_uses(compiled)
    for request_name, request in compiled.requests.items():
        uses = all_uses.get(request_name, [])
        base = ("requests", request_name)
        if request.params and any(use.use is not Use.SCRIPT for use in uses):
            path = schema_path(*base, "params")
            found.append(Refusal(path, RefusalReason.REQUEST_PARAMS_OUTSIDE_SCRIPT, Guardrail.CG4))
        carriage = request.idempotency.header
        if carriage is not None and not _carriage_header_allowed(carriage):
            path = schema_path(*base, "idempotency", "header")
            found.append(Refusal(path, RefusalReason.HEADER_NOT_ALLOWED, Guardrail.CG4))
        for header, template in request.headers.items():
            path = schema_path(*base, "headers", header)
            found += _header_refusals(path, header, template, reserved)
        for position, path, template in _templates(request):
            if position == "query" and any(not t.isprintable() for t in template.literals()):
                found.append(Refusal(path, RefusalReason.CONTROL_CHARACTER, Guardrail.CG4))
            for placeholder in template.placeholders():
                reason = _placeholder_refusal(compiled, request, placeholder, uses, kinds, position)
                if reason is not None:
                    found.append(Refusal(path, reason, Guardrail.CG4))
                    break
    return found + check_statements(compiled, kinds)


def check_limits(
    compiled: CompiledDefinition, kinds: KindRegistry = DEFAULT_KINDS
) -> list[Refusal]:
    """CG5: limits are ceilings; content may only lower them."""
    del kinds
    found: list[Refusal] = []
    if compiled.limits.page_size > MAX_PAGE_SIZE:
        found.append(Refusal("limits.pageSize", RefusalReason.LIMIT_ABOVE_CEILING, Guardrail.CG5))
    if compiled.limits.max_pages > MAX_PAGES:
        found.append(Refusal("limits.maxPages", RefusalReason.LIMIT_ABOVE_CEILING, Guardrail.CG5))
    if len(compiled.requests) > MAX_REQUESTS:
        found.append(Refusal("requests", RefusalReason.LIMIT_ABOVE_CEILING, Guardrail.CG5))
    for action_id, implementation in (
        compiled.connector.actions.items() if compiled.connector else ()
    ):
        timeout = implementation.timeout_seconds
        if timeout is not None and timeout > MAX_TIMEOUT_SECONDS:
            path = schema_path("connector", "actions", action_id, "timeoutSeconds")
            found.append(Refusal(path, RefusalReason.TIMEOUT_ABOVE_CEILING, Guardrail.CG5))
    return found


def check_read_mode(
    compiled: CompiledDefinition, kinds: KindRegistry = DEFAULT_KINDS
) -> list[Refusal]:
    """CG7: health, events, inventory and queries send ``effect: read`` requests only; a
    script's dry run is a preview; a native dry run writes its flag into a write."""
    del kinds
    found: list[Refusal] = []
    for name, uses in request_uses(compiled).items():
        request = compiled.requests.get(name)
        if request is None or request.effect is Effect.READ:
            continue
        for use in uses:
            if use.use in _READ_USES:
                found.append(Refusal(use.path, RefusalReason.WRITE_IN_READ_POSITION, Guardrail.CG7))
    for action_id, implementation in (
        compiled.connector.actions.items() if compiled.connector else ()
    ):
        if implementation.dry_run_mode is not DryRunMode.NATIVE:
            continue
        native_ok = not isinstance(implementation, ScriptImplementation) and (
            compiled.requests[implementation.request].native_dry_run_pointer is not None
        )
        if not native_ok:
            path = schema_path("connector", "actions", action_id, "dryRun")
            found.append(Refusal(path, RefusalReason.DRY_RUN_MODE_NOT_ALLOWED, Guardrail.CG7))
    return found


def purity_required(compiled: CompiledDefinition) -> PurityRequirements:
    """CG7, K6: the reads that are not a ``GET`` and the actions with a native dry run.
    Each needs the purity proof of this version in a TEST tenant before it counts."""
    native = (
        sorted(
            action_id
            for action_id, implementation in compiled.connector.actions.items()
            if implementation.dry_run_mode is DryRunMode.NATIVE
        )
        if compiled.connector
        else []
    )
    return PurityRequirements(
        non_get_reads=tuple(compiled.non_get_reads()), native_dry_runs=tuple(native)
    )


def check_contract(
    compiled: CompiledDefinition, kinds: KindRegistry = DEFAULT_KINDS
) -> list[Refusal]:
    """CG10: every action and query implements a known kind within its floor and
    ceilings. Tier-0 kinds are CG19's."""
    found: list[Refusal] = []
    connector = compiled.connector
    if connector is None:
        return found

    def refuse(path: str, reason: RefusalReason) -> None:
        found.append(Refusal(path, reason, Guardrail.CG10))

    for action_id, implementation in connector.actions.items():
        base = ("connector", "actions", action_id)
        if action_id.split(".", 1)[0] in TIER0_NAMESPACES:
            continue
        kind = kinds.actions.get(action_id)
        if kind is None:
            refuse(schema_path(*base), RefusalReason.UNKNOWN_KIND)
            continue
        if kind.tier0:
            continue
        if kind.capability not in compiled.capabilities:
            refuse(schema_path(*base), RefusalReason.CAPABILITY_NOT_DECLARED)
        risk = implementation.risk_class
        if risk is not None and risk_rank(risk) < risk_rank(kind.risk_floor):
            refuse(schema_path(*base, "riskClass"), RefusalReason.RISK_BELOW_FLOOR)
        ceiling, limit = kind.blast_radius_ceiling, implementation.blast_radius_limit
        if ceiling is not None and limit is not None and limit > ceiling:
            refuse(schema_path(*base, "blastRadiusLimit"), RefusalReason.BLAST_RADIUS_ABOVE_CEILING)
        timeout = implementation.timeout_seconds
        if timeout is not None and timeout > kind.timeout_ceiling_seconds:
            refuse(schema_path(*base, "timeoutSeconds"), RefusalReason.TIMEOUT_ABOVE_CEILING)
        if implementation.dry_run_mode not in kind.dry_run_modes:
            refuse(schema_path(*base, "dryRun"), RefusalReason.DRY_RUN_MODE_NOT_ALLOWED)
        if isinstance(implementation, ForEachImplementation):
            properties = _properties(kind.params_model)
            target = properties.get(implementation.for_each[1])
            if len(implementation.for_each) != _TOP_LEVEL or not _is_list(target):
                refuse(schema_path(*base, "forEach"), RefusalReason.FOR_EACH_NOT_A_LIST)
        if isinstance(implementation, ScriptImplementation):
            for index, name in enumerate(implementation.uses):
                if name not in compiled.requests:
                    refuse(schema_path(*base, "uses", index), RefusalReason.REQUEST_NOT_DECLARED)
    for name in connector.queries:
        resolved = resolve_query_kind(compiled, name, kinds)
        if isinstance(resolved, RefusalReason):
            refuse(schema_path("connector", "queries", name), resolved)
    found.extend(check_taxii_status(compiled, kinds))
    return found


def _taxii_status_requests(compiled: CompiledDefinition) -> frozenset[str]:
    return frozenset(
        name
        for name, request in compiled.requests.items()
        if request.response is not None and request.response.model is ResponseModel.TAXII_STATUS
    )


def _status_shape(request: RequestSpec, effect: Effect, method: Method) -> bool:
    return (
        request.effect is effect
        and request.method is method
        and request.media_type is MediaType.TAXII
        and request.paging.strategy is PagingStrategy.NONE
    )


def check_taxii_status(
    compiled: CompiledDefinition, kinds: KindRegistry = DEFAULT_KINDS
) -> list[Refusal]:
    """CG10 (AN-034): ``taxii_status`` answers only the write request of the action
    ``cti.publish_objects`` (one request, not ``forEach``, not a script's) and the ``GET``
    of the query ``cti.status``, each with ``mediaType: taxii`` and no paging. Every other
    position that sends such a request is ``taxii_status_not_allowed``, at that position."""
    status = _taxii_status_requests(compiled)
    if not status:
        return []
    found: list[Refusal] = []

    def refuse(path: str) -> None:
        found.append(Refusal(path, RefusalReason.TAXII_STATUS_NOT_ALLOWED, Guardrail.CG10))

    for name in sorted(status):
        request = compiled.requests[name]
        if request.media_type is not MediaType.TAXII or request.paging.strategy is not (
            PagingStrategy.NONE
        ):
            refuse(schema_path("requests", name, "response"))
    blocks: list[tuple[str, SourcePlan | ConnectorPlan | None]] = [
        ("source", compiled.source),
        ("connector", compiled.connector),
    ]
    for block, plan in blocks:
        if plan is None:
            continue
        if plan.health is not None and plan.health in status:
            refuse(schema_path(block, "health"))
        for key, read in (("events", plan.events), ("inventory", plan.inventory)):
            if read is not None and read.request in status:
                refuse(schema_path(block, key))
    connector = compiled.connector
    if connector is None:
        return found
    for action_id, implementation in connector.actions.items():
        path = schema_path("connector", "actions", action_id)
        if isinstance(implementation, ScriptImplementation):
            if status & set(implementation.uses):
                refuse(path)
            continue
        if implementation.request not in status:
            continue
        request = compiled.requests[implementation.request]
        if (
            action_id != TAXII_STATUS_ACTION
            or isinstance(implementation, ForEachImplementation)
            or not _status_shape(request, Effect.WRITE, Method.POST)
        ):
            refuse(path)
    for query, name in connector.queries.items():
        if name not in status:
            continue
        resolved = resolve_query_kind(compiled, query, kinds)
        kind_id = resolved.id if isinstance(resolved, QueryKind) else None
        if kind_id != TAXII_STATUS_QUERY or not _status_shape(
            compiled.requests[name], Effect.READ, Method.GET
        ):
            refuse(schema_path("connector", "queries", query))
    return found


def check_tier0(compiled: CompiledDefinition, kinds: KindRegistry = DEFAULT_KINDS) -> list[Refusal]:
    """CG19: tier 0 stays code. ``pam.*`` and ``pim.*`` kinds, and the code-only
    connectors (``cyberark``, ``entra-pim``, ``portal``), have no definition."""
    found: list[Refusal] = []
    if compiled.id in CODE_CONNECTORS:
        found.append(Refusal("id", RefusalReason.CODE_CONNECTOR_ONLY, Guardrail.CG19))
    connector = compiled.connector
    if connector is None:
        return found
    for action_id in connector.actions:
        kind = kinds.actions.get(action_id)
        if action_id.split(".", 1)[0] in TIER0_NAMESPACES or (kind is not None and kind.tier0):
            path = schema_path("connector", "actions", action_id)
            found.append(Refusal(path, RefusalReason.TIER0_NOT_CODE, Guardrail.CG19))
    for name in connector.queries:
        resolved = resolve_query_kind(compiled, name, kinds)
        if isinstance(resolved, QueryKind) and resolved.tier0:
            path = schema_path("connector", "queries", name)
            found.append(Refusal(path, RefusalReason.TIER0_NOT_CODE, Guardrail.CG19))
    return found


def check_statements(
    compiled: CompiledDefinition, kinds: KindRegistry = DEFAULT_KINDS
) -> list[Refusal]:
    """Every named statement passes the template check again (``content.statements``):
    one ``SELECT`` over its declared views, no ``;``, named parameters only. Run by the
    compiler and by every process that loads a compiled value, so a tampered value whose
    hash was forged along with it is still refused."""
    del kinds
    found: list[Refusal] = []
    for request_name, request in compiled.requests.items():
        for name, statement in request.statements.items():
            base = ("requests", request_name, "statements", name)
            for refused in check_statement(statement.text, statement.views, statement.parameters):
                path = schema_path(*base, refused.field)
                found.append(Refusal(path, refused.refusal_reason, refused.guardrail))
    return found


GuardrailCheck = Callable[[CompiledDefinition, KindRegistry], list[Refusal]]

GUARDRAILS: tuple[tuple[Guardrail, GuardrailCheck], ...] = (
    (Guardrail.CG1, check_auth),
    (Guardrail.CG3, check_paths),
    (Guardrail.CG4, check_inputs),
    (Guardrail.CG5, check_limits),
    (Guardrail.CG7, check_read_mode),
    (Guardrail.CG10, check_contract),
    (Guardrail.CG19, check_tier0),
)
"""The static guardrail suite, in the order it runs."""


def run_guardrails(
    compiled: CompiledDefinition, kinds: KindRegistry = DEFAULT_KINDS
) -> tuple[Refusal, ...]:
    """Every refusal of every static guardrail; empty when the definition passes."""
    found: list[Refusal] = []
    for _, check in GUARDRAILS:
        for refusal in check(compiled, kinds):
            if refusal not in found:
                found.append(refusal)
    return tuple(found)
