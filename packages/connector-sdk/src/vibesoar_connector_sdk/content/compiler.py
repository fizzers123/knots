"""The compiler: ``connector.yaml`` (and its scripts) to ``plan.CompiledDefinition``.

Four stages, each refusing with schema paths and reason codes (``DefinitionRefusedError``):

1. **schema**: the safe loader (``safe_yaml``), then ``schema.DefinitionDocument``
   (strict, unknown keys refused);
2. **compile**: templates parsed into literal parts and placeholders, every placeholder
   checked against the allowed roots (CG4), a path placeholder without ``segment`` refused
   (CG3), requests, mappings, actions and queries resolved, unused requests refused;
3. the ``CompiledDefinition`` built (CN-010's structural checks);
4. the **guardrail suite** (``guardrails.run_guardrails``), the contract check against the
   kinds (CG10) and tier 0 (CG19) included.

The result carries the canonical JSON of the compiled value and its SHA-256: keys sorted,
no whitespace, ASCII only, every field (defaults included). ``verify_compiled`` is the
other end: a process that loads a compiled value checks its hash, that it is canonical,
and runs the guardrail suite again.
"""

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from pydantic import BaseModel, ValidationError

from vibesoar_connector_sdk.content.guardrails import (
    DEFAULT_KINDS,
    KindRegistry,
    PurityRequirements,
    base_path_allowed,
    path_template_refusal,
    purity_required,
    run_guardrails,
)
from vibesoar_connector_sdk.content.refusals import (
    ROOT_PATH,
    DefinitionRefusedError,
    Guardrail,
    Refusal,
    RefusalReason,
    Refusals,
    schema_path,
)
from vibesoar_connector_sdk.content.safe_yaml import load_yaml
from vibesoar_connector_sdk.content.schema import (
    ActionDocument,
    AuthDocument,
    ConnectorDocument,
    DefinitionDocument,
    ReadDocument,
    RequestDocument,
    SourceDocument,
    StatementDocument,
    hidden_keys,
)
from vibesoar_connector_sdk.content.statements import check_statement
from vibesoar_connector_sdk.content.templates import ROOTS, parse_template
from vibesoar_connector_sdk.kinds import MAX_TIMEOUT_SECONDS
from vibesoar_connector_sdk.plan import (
    MAX_PAGE_SIZE,
    MAX_PAGES,
    TAXII_MATCH_KEY,
    ActionImplementation,
    AuthScheme,
    AuthSpec,
    BodyField,
    BodyTemplate,
    CompiledDefinition,
    ConnectorPlan,
    ConstMapping,
    Effect,
    Envelope,
    EventsPlan,
    FieldMapping,
    ForEachImplementation,
    FromMapping,
    IdempotencyCarriage,
    IdempotencyKind,
    InventoryPlan,
    Limits,
    LiteralList,
    Method,
    Paging,
    PagingStrategy,
    PointerMapping,
    RecordMapping,
    RecordTarget,
    RequestImplementation,
    RequestParamSpec,
    RequestParamType,
    RequestSpec,
    ResponseSpec,
    ScriptImplementation,
    SourcePlan,
    StatementParam,
    StatementParamType,
    StatementTemplate,
    Template,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import (
    MAX_DEFINITION_BYTES,
    ConnectorActionImplementation,
    ConnectorVersionSummary,
    DryRunMode,
)
from vibesoar_contracts.enums import EntityKind

_REQUEST_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_QUERY_KIND = _REQUEST_NAME
_ACTION_ID = re.compile(r"^[a-z_]+\.[a-z_]+$")
_PARAM_NAME = re.compile(r"^[a-z][A-Za-z0-9]{0,63}$")
_KEY = re.compile(r"^[A-Za-z_$@][A-Za-z0-9_$@.-]{0,63}$")
_TAXII_MATCH = re.compile(TAXII_MATCH_KEY)
"""``match[<field>]``: the plan refuses it outside a ``taxii`` read (AN-030)."""
_HEADER = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
_POINTER = re.compile(r"^(/([^/~]|~[01])*)*$")
_SLOT = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
_SCRIPT = re.compile(r"^actions/(?!test_)([a-z][a-z0-9_]{0,63})\.py$")
_FOR_EACH = re.compile(r"^params(\.[A-Za-z_][A-Za-z0-9_]{0,63}){1,3}$")
_MAX_POINTER = 256
_VIEW = re.compile(r"^[a-z][a-z0-9_]{0,63}\.[a-z][a-z0-9_]{0,63}\.[a-z][a-z0-9_]{0,63}$")
_STATEMENT_PARAM = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

_RECORD_FIELDS: dict[RecordTarget, tuple[frozenset[str], frozenset[str]]] = {
    RecordTarget.EVENT: (
        frozenset({"id", "kind", "occurredAt"}),
        frozenset({"entityIds", "payload"}),
    ),
    RecordTarget.INVENTORY_ITEM: (
        frozenset({"entityId", "kind", "displayName"}),
        frozenset({"attributes"}),
    ),
}
"""The SDK fields a record maps (``ConnectorEvent``, ``InventoryItem``), as ``plan``."""

_WRONG_TYPE_SUFFIX = "_type"


@dataclass(frozen=True)
class Compilation:
    """A compiled definition with its canonical JSON and hashes."""

    compiled: CompiledDefinition
    canonical_json: bytes
    sha256: str
    script_hashes: Mapping[str, str] = field(default_factory=dict)
    """Content path (``connectors/<id>/actions/<name>.py``) to SHA-256, tests included."""
    purity: PurityRequirements = field(default_factory=PurityRequirements)

    def summary(self) -> ConnectorVersionSummary:
        return summarize(self.compiled)


def canonical_json(compiled: CompiledDefinition) -> bytes:
    """Keys sorted, no whitespace, ASCII, every field: the bytes that are hashed."""
    value = compiled.model_dump(mode="json", by_alias=True)
    text = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return text.encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compiled_sha256(compiled: CompiledDefinition) -> str:
    return sha256_hex(canonical_json(compiled))


def summarize(compiled: CompiledDefinition) -> ConnectorVersionSummary:
    """Requests by effect, actions and their implementation, the query kinds: names and
    counts only (``connector_versions``, the connector page)."""
    actions = compiled.connector.actions if compiled.connector else {}
    queries = compiled.connector.queries if compiled.connector else {}
    return ConnectorVersionSummary(
        reads=len(compiled.requests_by_effect(Effect.READ)),
        writes=len(compiled.requests_by_effect(Effect.WRITE)),
        non_get_reads=compiled.non_get_reads(),
        native_dry_runs=sorted(
            a for a, impl in actions.items() if impl.dry_run_mode is DryRunMode.NATIVE
        ),
        actions=[
            ConnectorActionImplementation(
                action_id=action_id,
                implementation=impl.implementation,
                request_names=impl.request_names(),
            )
            for action_id, impl in sorted(actions.items())
        ],
        query_kinds=sorted(queries),
        role=compiled.role,
    )


def _reason(error_type: str) -> RefusalReason:
    if error_type == "extra_forbidden":
        return RefusalReason.UNKNOWN_KEY
    if error_type == "missing":
        return RefusalReason.MISSING_KEY
    if error_type.endswith(_WRONG_TYPE_SUFFIX):
        return RefusalReason.WRONG_TYPE
    return RefusalReason.INVALID_VALUE


def validation_refusals(
    error: ValidationError, *prefix: str | int, reason: RefusalReason | None = None
) -> list[Refusal]:
    """A pydantic error as refusals: the location as a schema path, the type as a reason."""
    found: list[Refusal] = []
    for item in error.errors(include_url=False, include_context=False, include_input=False):
        refusal = Refusal(schema_path(*prefix, *item["loc"]), reason or _reason(item["type"]))
        if refusal not in found:
            found.append(refusal)
    return found


def _pointer(value: JsonValue) -> str | None:
    if isinstance(value, str) and len(value) <= _MAX_POINTER and _POINTER.match(value):
        return value
    return None


class _Compiler:
    def __init__(
        self,
        document: DefinitionDocument,
        scripts: Mapping[str, bytes] | None,
        expected_id: str | None,
    ) -> None:
        self.doc = document
        self.scripts = scripts
        self.expected_id = expected_id
        self.refusals = Refusals()
        self.script_hashes: dict[str, str] = {}

    def add(self, path: str, reason: RefusalReason, guardrail: Guardrail | None = None) -> None:
        self.refusals.add(path, reason, guardrail)

    def build[M: BaseModel](
        self, model: type[M], at: tuple[str | int, ...], /, **values: object
    ) -> M | None:
        try:
            return model.model_validate(values)
        except ValidationError as error:
            self.refusals.extend(validation_refusals(error, *at, reason=RefusalReason.PLAN_INVALID))
            return None

    def compile(self) -> CompiledDefinition:
        doc = self.doc
        if self.expected_id is not None and doc.id != self.expected_id:
            self.add("id", RefusalReason.ID_MISMATCH)
        if len(set(doc.capabilities)) != len(doc.capabilities):
            self.add("capabilities", RefusalReason.INVALID_VALUE)
        auth = self._auth(doc.auth)
        headers = self._headers(doc.headers)
        requests = self._requests(doc.requests)
        source = self._source(doc.source) if doc.source is not None else None
        connector = self._connector(doc.connector) if doc.connector is not None else None
        if doc.source is None and doc.connector is None:
            self.add(ROOT_PATH, RefusalReason.BLOCK_MISSING)
        self._unused(doc)
        limits = self._limits()
        self.refusals.raise_if_any()
        compiled = self.build(
            CompiledDefinition,
            (),
            schema_version=doc.schema_version,
            id=doc.id,
            product=doc.product,
            capabilities=tuple(doc.capabilities),
            auth=auth,
            headers=headers,
            requests=requests,
            source=source,
            connector=connector,
            limits=limits,
        )
        self.refusals.raise_if_any()
        if compiled is None:  # pragma: no cover - build() either returns or adds a refusal
            raise DefinitionRefusedError([Refusal(ROOT_PATH, RefusalReason.PLAN_INVALID)])
        return compiled

    def _auth(self, auth: AuthDocument) -> AuthSpec | None:
        schemes = {scheme.value for scheme in AuthScheme}
        if auth.scheme not in schemes:
            self.add("auth.scheme", RefusalReason.AUTH_SCHEME_NOT_ALLOWED, Guardrail.CG1)
            return None
        if not _SLOT.match(auth.slot):
            self.add("auth.slot", RefusalReason.SLOT_INVALID, Guardrail.CG1)
            return None
        needs_header = auth.scheme == AuthScheme.API_KEY_HEADER.value
        if needs_header != (auth.header is not None):
            path = "auth.header" if auth.header is not None else "auth"
            self.add(path, RefusalReason.MISSING_KEY if needs_header else RefusalReason.UNKNOWN_KEY)
            return None
        if auth.header is not None and not _HEADER.match(auth.header):
            self.add("auth.header", RefusalReason.AUTH_HEADER_NOT_ALLOWED, Guardrail.CG1)
            return None
        return self.build(
            AuthSpec, ("auth",), scheme=AuthScheme(auth.scheme), slot=auth.slot, header=auth.header
        )

    def _headers(self, headers: Mapping[str, str]) -> dict[str, Template]:
        compiled: dict[str, Template] = {}
        for name, text in headers.items():
            path = schema_path("headers", name)
            if not _HEADER.match(name):
                self.add(path, RefusalReason.HEADER_NOT_ALLOWED, Guardrail.CG4)
                continue
            template = parse_template(text, path, self.refusals)
            if template is None:
                continue
            if any(p.root != "instance" for p in template.placeholders()):
                self.add(path, RefusalReason.HEADER_VALUE_NOT_ALLOWED, Guardrail.CG4)
                continue
            compiled[name] = template
        return compiled

    def _requests(self, requests: Mapping[str, RequestDocument]) -> dict[str, RequestSpec]:
        compiled: dict[str, RequestSpec] = {}
        for name, request in requests.items():
            if not _REQUEST_NAME.match(name):
                self.add(schema_path("requests", name), RefusalReason.INVALID_KEY)
                continue
            spec = self._request(name, request)
            if spec is not None:
                compiled[name] = spec
        return compiled

    def _request(self, name: str, doc: RequestDocument) -> RequestSpec | None:
        base = ("requests", name)
        before = len(self.refusals)
        params = self._params(base, doc.params)
        declared = tuple(params)
        path = self._path(base, doc.path, declared)
        query: dict[str, Template] = {}
        for key, text in doc.query.items():
            key_path = schema_path(*base, "query", key)
            if not (_KEY.match(key) or _TAXII_MATCH.fullmatch(key)):
                self.add(key_path, RefusalReason.INVALID_KEY)
                continue
            template = parse_template(text, key_path, self.refusals, declared=declared)
            if template is not None:
                query[key] = template
        headers: dict[str, Template] = {}
        for header, text in doc.headers.items():
            header_path = schema_path(*base, "headers", header)
            if not _HEADER.match(header):
                self.add(header_path, RefusalReason.HEADER_NOT_ALLOWED, Guardrail.CG4)
                continue
            template = parse_template(text, header_path, self.refusals, declared=declared)
            if template is not None:
                headers[header] = template
        body = self._body(base, doc.body, declared)
        if doc.method is Method.GET and doc.body is not None:
            self.add(schema_path(*base, "body"), RefusalReason.BODY_NOT_ALLOWED)
        response = self._response(base, doc)
        paging = self._paging(base, doc, response)
        native = self._native_dry_run(base, doc)
        idempotency = self._idempotency(base, doc)
        statements = self._statements(base, doc.statements, declared)
        if len(self.refusals) > before:
            return None
        return self.build(
            RequestSpec,
            base,
            name=name,
            effect=doc.effect,
            method=doc.method,
            path=path,
            query=query,
            headers=headers,
            body=body,
            params=params,
            response=response,
            paging=paging,
            idempotency=idempotency,
            native_dry_run_pointer=native,
            statements=statements,
            media_type=doc.media_type,
        )

    def _statements(
        self,
        base: tuple[str, ...],
        statements: Mapping[str, StatementDocument],
        declared: tuple[str, ...],
    ) -> dict[str, StatementTemplate]:
        """Named statements (LY-032): each template's text through the statement check
        (one ``SELECT`` over its declared views, named parameters only, LY-T10)."""
        compiled: dict[str, StatementTemplate] = {}
        for name, doc in statements.items():
            at = (*base, "statements", name)
            if not _REQUEST_NAME.match(name):
                self.add(schema_path(*at), RefusalReason.INVALID_KEY)
                continue
            statement = self._statement(at, doc, declared)
            if statement is not None:
                compiled[name] = statement
        return compiled

    def _statement(
        self, at: tuple[str, ...], doc: StatementDocument, declared: tuple[str, ...]
    ) -> StatementTemplate | None:
        before = len(self.refusals)
        if not doc.views:
            self.add(schema_path(*at, "views"), RefusalReason.MISSING_KEY)
        for index, view in enumerate(doc.views):
            if not _VIEW.match(view):
                self.add(schema_path(*at, "views", index), RefusalReason.INVALID_VALUE)
        kinds = {kind.value for kind in EntityKind}
        if doc.entity_kind is not None and doc.entity_kind not in kinds:
            self.add(schema_path(*at, "entityKind"), RefusalReason.INVALID_VALUE)
        types = {t.value for t in StatementParamType}
        parameters: dict[str, StatementParam] = {}
        for key, param in doc.parameters.items():
            path = schema_path(*at, "parameters", key)
            if not _STATEMENT_PARAM.match(key):
                self.add(path, RefusalReason.INVALID_KEY)
                continue
            if param.type not in types:
                self.add(schema_path(*at, "parameters", key, "type"), RefusalReason.INVALID_VALUE)
                continue
            value_path = schema_path(*at, "parameters", key, "value")
            template = parse_template(param.value, value_path, self.refusals, declared=declared)
            if template is not None:
                parameters[key] = StatementParam(
                    type=StatementParamType(param.type), value=template
                )
        for refused in check_statement(doc.text, doc.views, doc.parameters):
            self.add(schema_path(*at, refused.field), refused.refusal_reason, refused.guardrail)
        if len(self.refusals) > before:
            return None
        return self.build(
            StatementTemplate,
            at,
            text=doc.text,
            views=tuple(doc.views),
            entity_kind=None if doc.entity_kind is None else EntityKind(doc.entity_kind),
            parameters=parameters,
        )

    def _params(
        self, base: tuple[str, ...], params: Mapping[str, JsonValue]
    ) -> dict[str, RequestParamSpec]:
        compiled: dict[str, RequestParamSpec] = {}
        types = {t.value for t in RequestParamType}
        for key, value in params.items():
            path = (*base, "params", key)
            if not _PARAM_NAME.match(key) or key in ROOTS:
                self.add(schema_path(*path), RefusalReason.INVALID_KEY)
                continue
            if isinstance(value, str):
                if value not in types:
                    self.add(schema_path(*path), RefusalReason.INVALID_VALUE)
                    continue
                spec = self.build(RequestParamSpec, path, type=RequestParamType(value))
            elif isinstance(value, dict):
                try:
                    spec = RequestParamSpec.model_validate(value)
                except ValidationError as error:
                    self.refusals.extend(validation_refusals(error, *path))
                    continue
            else:
                self.add(schema_path(*path), RefusalReason.WRONG_TYPE)
                continue
            if spec is not None:
                compiled[key] = spec
        return compiled

    def _path(self, base: tuple[str, ...], text: str, declared: tuple[str, ...]) -> Template | None:
        path = schema_path(*base, "path")
        template = parse_template(text, path, self.refusals, declared=declared)
        if template is None:
            return None
        reason = path_template_refusal(template)
        if reason is not None:
            self.add(path, reason, Guardrail.CG3)
            return None
        return template

    def _body(
        self, base: tuple[str, ...], body: JsonValue, declared: tuple[str, ...]
    ) -> BodyTemplate | None:
        path = schema_path(*base, "body")
        if body is None:
            return None
        if isinstance(body, str):
            return parse_template(body, path, self.refusals, declared=declared)
        if not isinstance(body, dict):
            self.add(path, RefusalReason.WRONG_TYPE)
            return None
        fields: dict[str, BodyField] = {}
        for key, value in body.items():
            field_path = schema_path(*base, "body", key)
            if not _KEY.match(key):
                self.add(field_path, RefusalReason.INVALID_KEY)
                continue
            if isinstance(value, list):
                literal = self._literal_list(field_path, value)
                if literal is not None:
                    fields[key] = literal
                continue
            if not isinstance(value, str):
                self.add(field_path, RefusalReason.WRONG_TYPE)
                continue
            template = parse_template(value, field_path, self.refusals, declared=declared)
            if template is not None:
                fields[key] = template
        return fields

    def _literal_list(self, path: str, value: list[JsonValue]) -> LiteralList | None:
        """A body field that is a fixed list of strings (``fields: [alertId, riskScore]``):
        literal text only, never a placeholder."""
        if not all(isinstance(item, str) for item in value):
            self.add(path, RefusalReason.WRONG_TYPE)
            return None
        if any("{{" in str(item) or "}}" in str(item) for item in value):
            self.add(path, RefusalReason.INVALID_VALUE)
            return None
        try:
            return LiteralList(items=tuple(str(item) for item in value))
        except ValidationError:
            self.add(path, RefusalReason.INVALID_VALUE)
            return None

    def _response(self, base: tuple[str, ...], doc: RequestDocument) -> ResponseSpec | None:
        response = doc.response
        if response is None:
            return None
        path = (*base, "response")
        if (response.model is None) == (response.envelope is None):
            self.add(schema_path(*path), RefusalReason.INVALID_VALUE)
            return None
        if response.envelope is None:
            if response.truncated is not None:
                self.add(schema_path(*path, "truncated"), RefusalReason.INVALID_VALUE)
                return None
            return self.build(ResponseSpec, path, model=response.model)
        envelope = response.envelope
        ok = True
        if not _KEY.match(envelope.items):
            self.add(schema_path(*path, "envelope", "list"), RefusalReason.INVALID_VALUE)
            ok = False
        if envelope.next is not None and not _KEY.match(envelope.next):
            self.add(schema_path(*path, "envelope", "next"), RefusalReason.INVALID_VALUE)
            ok = False
        truncated = None
        if response.truncated is not None:
            truncated = _pointer(response.truncated)
            if truncated is None:
                self.add(schema_path(*path, "truncated"), RefusalReason.POINTER_INVALID)
                ok = False
        if not ok:
            return None
        built = self.build(
            Envelope,
            (*path, "envelope"),
            items_field=envelope.items,
            next_link_field=envelope.next,
            truncated_pointer=truncated,
        )
        return self.build(ResponseSpec, path, envelope=built) if built is not None else None

    def _paging(
        self, base: tuple[str, ...], doc: RequestDocument, response: ResponseSpec | None
    ) -> Paging:
        default = Paging()
        paging = doc.paging
        if paging is None:
            return default
        path = schema_path(*base, "paging")
        keys = [*paging.keep, paging.skip_param or "", paging.top_param or ""]
        if any(key and not _KEY.match(key) for key in keys):
            self.add(path, RefusalReason.INVALID_VALUE)
            return default
        try:
            built = Paging(
                strategy=paging.strategy,
                keep=tuple(paging.keep),
                skip_param=paging.skip_param,
                top_param=paging.top_param,
            )
        except ValidationError:
            self.add(path, RefusalReason.INVALID_VALUE)
            return default
        envelope = response.envelope if response is not None else None
        if built.strategy is PagingStrategy.NEXT_LINK and (
            envelope is None or envelope.next_link_field is None
        ):
            self.add(path, RefusalReason.INVALID_VALUE)
        return built

    def _native_dry_run(self, base: tuple[str, ...], doc: RequestDocument) -> str | None:
        if doc.dry_run is None:
            return None
        path = schema_path(*base, "dryRun")
        pointer = _pointer(doc.dry_run.native)
        if pointer is None or not pointer:
            self.add(path, RefusalReason.POINTER_INVALID)
            return None
        if doc.effect is not Effect.WRITE or doc.body is None:
            self.add(path, RefusalReason.DRY_RUN_MODE_NOT_ALLOWED, Guardrail.CG7)
            return None
        return pointer

    def _idempotency(self, base: tuple[str, ...], doc: RequestDocument) -> IdempotencyCarriage:
        path = schema_path(*base, "idempotency")
        value = doc.idempotency
        none = IdempotencyCarriage()
        if value is None:
            if doc.effect is Effect.WRITE:
                self.add(path, RefusalReason.IDEMPOTENCY_UNDECLARED, Guardrail.CG6)
            return none
        if value == IdempotencyKind.NONE.value:
            return none
        if isinstance(value, dict) and len(value) == 1:
            header = value.get("header")
            pointer = value.get("body")
            if isinstance(header, str) and _HEADER.match(header):
                return IdempotencyCarriage(kind=IdempotencyKind.HEADER, header=header)
            if pointer is not None:
                checked = _pointer(pointer)
                if not checked:
                    self.add(
                        schema_path(*base, "idempotency", "body"), RefusalReason.POINTER_INVALID
                    )
                    return none
                if doc.body is None:
                    self.add(path, RefusalReason.INVALID_VALUE)
                    return none
                return IdempotencyCarriage(kind=IdempotencyKind.BODY, body_pointer=checked)
        self.add(path, RefusalReason.INVALID_VALUE)
        return none

    def _record(
        self, read: ReadDocument, target: RecordTarget, base: tuple[str, ...]
    ) -> RecordMapping | None:
        required, optional = _RECORD_FIELDS[target]
        path = (*base, "record")
        fields: dict[str, FieldMapping] = {}
        ok = True
        for name in sorted(required - set(read.record)):
            self.add(schema_path(*path, name), RefusalReason.MAPPING_FIELD_MISSING)
            ok = False
        for name, value in read.record.items():
            field_path = (*path, name)
            if name not in required | optional:
                self.add(schema_path(*field_path), RefusalReason.MAPPING_FIELD_UNKNOWN)
                ok = False
                continue
            mapping = self._field(value, field_path)
            if mapping is None:
                ok = False
            else:
                fields[name] = mapping
        if not ok:
            return None
        return self.build(RecordMapping, path, target=target, fields=fields)

    def _field(self, value: JsonValue, path: tuple[str, ...]) -> FieldMapping | None:
        if isinstance(value, str):
            pointer = _pointer(value)
            if pointer is None:
                self.add(schema_path(*path), RefusalReason.POINTER_INVALID)
                return None
            return PointerMapping(pointer=pointer)
        if isinstance(value, dict) and set(value) == {"const"}:
            return self.build(ConstMapping, path, value=value["const"])
        if isinstance(value, dict) and "from" in value and set(value) <= {"from", "drop"}:
            source = _pointer(value["from"])
            drop_value = value.get("drop", [])
            drops = drop_value if isinstance(drop_value, list) else None
            if source is None:
                self.add(schema_path(*path, "from"), RefusalReason.POINTER_INVALID)
                return None
            if drops is None:
                self.add(schema_path(*path, "drop"), RefusalReason.WRONG_TYPE)
                return None
            pointers: list[str] = []
            for index, item in enumerate(drops):
                checked = _pointer(item)
                if checked is None:
                    self.add(schema_path(*path, "drop", index), RefusalReason.POINTER_INVALID)
                    return None
                pointers.append(checked)
            return self.build(FromMapping, path, pointer=source, drop=tuple(pointers))
        self.add(schema_path(*path), RefusalReason.INVALID_VALUE)
        return None

    def _declared(self, name: str, path: str) -> bool:
        if name in self.doc.requests:
            return True
        self.add(path, RefusalReason.REQUEST_NOT_DECLARED)
        return False

    def _base_path(self, block: str, value: str) -> bool:
        if base_path_allowed(value):
            return True
        self.add(schema_path(block, "basePath"), RefusalReason.BASE_PATH_INVALID, Guardrail.CG3)
        return False

    def _reads(
        self, block: str, events_doc: ReadDocument | None, inventory_doc: ReadDocument | None
    ) -> tuple[EventsPlan | None, InventoryPlan | None]:
        """A block's ``events`` and ``inventory`` (the source's, or an action product's own
        at the connector's base path)."""
        events = inventory = None
        if events_doc is not None:
            self._declared(events_doc.request, schema_path(block, "events", "request"))
            record = self._record(events_doc, RecordTarget.EVENT, (block, "events"))
            if record is not None:
                events = self.build(
                    EventsPlan, (block, "events"), request=events_doc.request, record=record
                )
        if inventory_doc is not None:
            self._declared(inventory_doc.request, schema_path(block, "inventory", "request"))
            base = (block, "inventory")
            record = self._record(inventory_doc, RecordTarget.INVENTORY_ITEM, base)
            if record is not None:
                inventory = self.build(
                    InventoryPlan, base, request=inventory_doc.request, record=record
                )
        return events, inventory

    def _source(self, source: SourceDocument) -> SourcePlan | None:
        before = len(self.refusals)
        self._base_path("source", source.base_path)
        self._declared(source.health.request, "source.health.request")
        events, inventory = self._reads("source", source.events, source.inventory)
        if source.events is None and source.inventory is None:
            self.add("source", RefusalReason.BLOCK_MISSING)
        if len(self.refusals) > before:
            return None
        return self.build(
            SourcePlan,
            ("source",),
            base_path=source.base_path,
            health=source.health.request,
            events=events,
            inventory=inventory,
        )

    def _connector(self, connector: ConnectorDocument) -> ConnectorPlan | None:
        """A connector block needs actions, queries or reads. FT-021: a product KNOTS only
        reads (Exabeam's alert search) has a connector block with its own reads and no
        health request of KNOTS' shape."""
        before = len(self.refusals)
        self._base_path("connector", connector.base_path)
        if connector.health is not None:
            self._declared(connector.health.request, "connector.health.request")
        actions: dict[str, ActionImplementation] = {}
        scripts_seen: dict[str, str] = {}
        for action_id, action in connector.actions.items():
            implementation = self._action(action_id, action, scripts_seen)
            if implementation is not None:
                actions[action_id] = implementation
        queries: dict[str, str] = {}
        for name, query in connector.queries.items():
            path = schema_path("connector", "queries", name)
            if not _QUERY_KIND.match(name):
                self.add(path, RefusalReason.INVALID_KEY)
                continue
            if self._declared(query.request, schema_path("connector", "queries", name, "request")):
                queries[name] = query.request
        events, inventory = self._reads("connector", connector.events, connector.inventory)
        reads = connector.events is not None or connector.inventory is not None
        if not connector.actions and not connector.queries and not reads:
            self.add("connector", RefusalReason.BLOCK_MISSING)
        if len(self.refusals) > before:
            return None
        return self.build(
            ConnectorPlan,
            ("connector",),
            base_path=connector.base_path,
            health=connector.health.request if connector.health else None,
            actions=actions,
            queries=queries,
            events=events,
            inventory=inventory,
        )

    def _action(
        self, action_id: str, doc: ActionDocument, scripts_seen: dict[str, str]
    ) -> ActionImplementation | None:
        base = ("connector", "actions", action_id)
        before = len(self.refusals)
        if not _ACTION_ID.match(action_id):
            self.add(schema_path(*base), RefusalReason.INVALID_KEY)
            return None
        if (doc.request is None) == (doc.script is None):
            self.add(schema_path(*base), RefusalReason.INVALID_VALUE)
            return None
        timeout = doc.timeout_seconds
        if timeout is not None and timeout > MAX_TIMEOUT_SECONDS:
            self.add(
                schema_path(*base, "timeoutSeconds"),
                RefusalReason.TIMEOUT_ABOVE_CEILING,
                Guardrail.CG5,
            )
        effective: dict[str, object] = {
            "risk_class": doc.risk_class,
            "blast_radius_limit": doc.blast_radius_limit,
            "timeout_seconds": timeout,
        }
        if doc.script is not None:
            return self._script_action(action_id, doc, scripts_seen, effective, before)
        request = doc.request or ""
        if doc.uses is not None:
            self.add(schema_path(*base, "uses"), RefusalReason.UNKNOWN_KEY)
        declared = self._declared(request, schema_path(*base, "request"))
        native_field = declared and self.doc.requests[request].dry_run is not None
        mode = doc.dry_run or (DryRunMode.NATIVE if native_field else DryRunMode.PREVIEW)
        if mode is DryRunMode.NATIVE and declared and not native_field:
            self.add(
                schema_path(*base, "dryRun"), RefusalReason.DRY_RUN_MODE_NOT_ALLOWED, Guardrail.CG7
            )
        for_each: tuple[str, ...] | None = None
        if doc.for_each is not None:
            if not _FOR_EACH.match(doc.for_each):
                self.add(schema_path(*base, "forEach"), RefusalReason.INVALID_VALUE)
            for_each = tuple(doc.for_each.split("."))
        if len(self.refusals) > before:
            return None
        if for_each is not None:
            return self.build(
                ForEachImplementation,
                base,
                request=request,
                for_each=for_each,
                dry_run_mode=mode,
                **effective,
            )
        return self.build(
            RequestImplementation, base, request=request, dry_run_mode=mode, **effective
        )

    def _script_action(
        self,
        action_id: str,
        doc: ActionDocument,
        scripts_seen: dict[str, str],
        effective: Mapping[str, object],
        before: int,
    ) -> ScriptImplementation | None:
        base = ("connector", "actions", action_id)
        script = doc.script or ""
        script_path = schema_path(*base, "script")
        if doc.for_each is not None:
            self.add(schema_path(*base, "forEach"), RefusalReason.UNKNOWN_KEY)
        if doc.dry_run is DryRunMode.NATIVE:
            self.add(
                schema_path(*base, "dryRun"), RefusalReason.DRY_RUN_MODE_NOT_ALLOWED, Guardrail.CG7
            )
        match = _SCRIPT.match(script)
        if match is None:
            self.add(script_path, RefusalReason.INVALID_VALUE)
        else:
            if match.group(1) != action_id.replace(".", "_"):
                self.add(script_path, RefusalReason.SCRIPT_NAME_MISMATCH)
            if script in scripts_seen:
                self.add(script_path, RefusalReason.SCRIPT_SHARED)
            scripts_seen[script] = action_id
        uses = doc.uses or []
        if not uses:
            self.add(schema_path(*base, "uses"), RefusalReason.MISSING_KEY)
        if len(set(uses)) != len(uses):
            self.add(schema_path(*base, "uses"), RefusalReason.INVALID_VALUE)
        for index, name in enumerate(uses):
            self._declared(name, schema_path(*base, "uses", index))
        digest = self._script_digest(script, script_path) if match is not None else None
        if len(self.refusals) > before or digest is None:
            return None
        return self.build(
            ScriptImplementation,
            base,
            script=f"connectors/{self.doc.id}/{script}",
            script_sha256=digest,
            uses=tuple(uses),
            dry_run_mode=DryRunMode.PREVIEW,
            **effective,
        )

    def _script_digest(self, script: str, path: str) -> str | None:
        scripts = self.scripts or {}
        content = scripts.get(script)
        if content is None:
            self.add(path, RefusalReason.SCRIPT_MISSING)
            return None
        test = script.replace("actions/", "actions/test_", 1)
        if test not in scripts:
            self.add(path, RefusalReason.SCRIPT_TEST_MISSING)
            return None
        for name in (script, test):
            self.script_hashes[f"connectors/{self.doc.id}/{name}"] = sha256_hex(scripts[name])
        return self.script_hashes[f"connectors/{self.doc.id}/{script}"]

    def _unused(self, doc: DefinitionDocument) -> None:
        used: set[str] = set()
        if doc.source is not None:
            used.add(doc.source.health.request)
            used.update(r.request for r in (doc.source.events, doc.source.inventory) if r)
        if doc.connector is not None:
            if doc.connector.health is not None:
                used.add(doc.connector.health.request)
            for action in doc.connector.actions.values():
                used.update(n for n in (action.request, *(action.uses or [])) if n)
            used.update(query.request for query in doc.connector.queries.values())
            used.update(r.request for r in (doc.connector.events, doc.connector.inventory) if r)
        for name in doc.requests:
            if name not in used:
                self.add(schema_path("requests", name), RefusalReason.REQUEST_UNUSED)

    def _limits(self) -> Limits:
        limits = self.doc.limits
        page_size = MAX_PAGE_SIZE if limits.page_size is None else limits.page_size
        max_pages = MAX_PAGES if limits.max_pages is None else limits.max_pages
        if page_size > MAX_PAGE_SIZE:
            self.add("limits.pageSize", RefusalReason.LIMIT_ABOVE_CEILING, Guardrail.CG5)
            page_size = MAX_PAGE_SIZE
        if max_pages > MAX_PAGES:
            self.add("limits.maxPages", RefusalReason.LIMIT_ABOVE_CEILING, Guardrail.CG5)
            max_pages = MAX_PAGES
        return Limits(page_size=page_size, max_pages=max_pages)


def parse_document(data: str | bytes) -> DefinitionDocument:
    """The safe loader and the strict schema: the ``schema`` check."""
    raw = load_yaml(data, max_bytes=MAX_DEFINITION_BYTES)
    refusals = Refusals()
    for path in hidden_keys(raw):
        refusals.add(path, RefusalReason.UNKNOWN_KEY)
    try:
        document = DefinitionDocument.model_validate_json(json.dumps(raw))
    except ValidationError as error:
        refusals.extend(validation_refusals(error))
        raise DefinitionRefusedError(refusals.items()) from None
    refusals.raise_if_any()
    return document


def compile_document(
    document: DefinitionDocument,
    *,
    scripts: Mapping[str, bytes] | None = None,
    expected_id: str | None = None,
    kinds: KindRegistry = DEFAULT_KINDS,
) -> Compilation:
    """Compile a validated document, then run the guardrail suite."""
    compiler = _Compiler(document, scripts, expected_id)
    compiled = compiler.compile()
    refusals = run_guardrails(compiled, kinds)
    if refusals:
        raise DefinitionRefusedError(refusals)
    data = canonical_json(compiled)
    return Compilation(
        compiled=compiled,
        canonical_json=data,
        sha256=sha256_hex(data),
        script_hashes=dict(sorted(compiler.script_hashes.items())),
        purity=purity_required(compiled),
    )


def compile_definition(
    data: str | bytes,
    *,
    scripts: Mapping[str, bytes] | None = None,
    expected_id: str | None = None,
    kinds: KindRegistry = DEFAULT_KINDS,
) -> Compilation:
    """``connector.yaml`` (and its ``actions/*.py``, keyed by their path in the folder) to
    a ``Compilation``, or ``DefinitionRefusedError`` with every refusal of the first
    failing stage."""
    document = parse_document(data)
    return compile_document(document, scripts=scripts, expected_id=expected_id, kinds=kinds)


def verify_compiled(
    data: bytes, expected_sha256: str, *, kinds: KindRegistry = DEFAULT_KINDS
) -> CompiledDefinition:
    """What a process does before it loads a compiled value (ADR 0018 section 5, step 8;
    CG18): the hash, the canonical form, the structure, the guardrail suite."""
    if sha256_hex(data) != expected_sha256:
        raise DefinitionRefusedError([Refusal(ROOT_PATH, RefusalReason.HASH_MISMATCH)])
    try:
        compiled = CompiledDefinition.model_validate_json(data)
    except ValidationError as error:
        raise DefinitionRefusedError(
            validation_refusals(error, reason=RefusalReason.PLAN_INVALID)
        ) from None
    if canonical_json(compiled) != data:
        raise DefinitionRefusedError([Refusal(ROOT_PATH, RefusalReason.NOT_CANONICAL)])
    refusals = run_guardrails(compiled, kinds)
    if refusals:
        raise DefinitionRefusedError(refusals)
    return compiled
