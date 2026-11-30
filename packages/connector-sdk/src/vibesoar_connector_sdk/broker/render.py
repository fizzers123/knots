"""Rendering a named request: placeholders through the closed filter set (ADR 0018,
"The template language", CG3, CG4).

Nothing is evaluated. A placeholder names an input root (``params``, ``item``,
``cursor.since``, ``page.size``, ``action.id``, ``action.paramsType``, ``query.kind``,
``instance.<attr>``) or a declared param of a script's request; the value comes from
``Inputs`` and nowhere else, so a definition can send only its own inputs. Secrets are
never an input.

Every refusal is a ``RenderRefused`` with a code from the catalog; the broker turns it
into ``BrokerRefusedError`` with the connector and the request name. No message names a
value or a rendered path.
"""

import copy
import json
import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final
from urllib.parse import quote

from vibesoar_connector_sdk.broker.refusals import BrokerRefusal
from vibesoar_connector_sdk.plan import (
    BodyTemplate,
    Filter,
    JsonPointer,
    LiteralPart,
    Method,
    Placeholder,
    RequestSpec,
    StatementTemplate,
    Template,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import RequestEffect

Value = JsonValue | datetime
"""What an input can be: JSON, or the cursor's time."""

MAX_HEADER_VALUE: Final = 1024
REFUSED_IN_PATH: Final = ("//", "\\", "%2e", "%2f", "%5c", "%25", "@", "?", "#", "://")
"""CG3, compared case-insensitively on the rendered path. ``%25`` (an encoded ``%``) is
refused as well, so a value can never smuggle a double-encoded ``..`` or ``/``."""
_PATH_CHARS = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:%/-]*$")
_CONTENT_HEADER = re.compile(r"^X-[A-Za-z0-9-]{1,64}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_ENTITY_ID = re.compile(r"^[a-z_]+:[^\s/]{1,250}$")
_INSTANCE_SEGMENT = re.compile(r"^[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,127}$")
"""An instance attribute in a path (CG4, AN-038: ``readCollections``) is one plain segment:
unreserved characters only, not starting with a dot. No ``/``, no ``%`` (so no encoded
dot or slash), no control character, never ``.`` or ``..``; anything else is refused,
never escaped into the path."""
FIXED_HEADER_VALUES: Final[Mapping[str, frozenset[str]]] = {
    "accept": frozenset({"application/json"}),
    "content-type": frozenset({"application/json"}),
}
"""``Accept`` and ``Content-Type`` from an allowlist (CG4)."""


class RenderRefused(Exception):  # noqa: N818 - a refusal, carried as its code
    """A request could not be rendered within the guardrails."""

    def __init__(self, code: BrokerRefusal) -> None:
        super().__init__(code.value)
        self.code = code


def header_allowed(name: str) -> bool:
    """CG4: ``X-…`` (never ``X-Forwarded-*``), ``Accept`` or ``Content-Type``. Never
    ``Authorization``, ``Cookie``, ``Host``, ``Proxy-*``, ``Forwarded`` or the idempotency
    header (the broker sets those)."""
    lower = name.lower()
    if lower in FIXED_HEADER_VALUES:
        return True
    return _CONTENT_HEADER.fullmatch(name) is not None and not lower.startswith("x-forwarded")


@dataclass(frozen=True, repr=False)
class Inputs:
    """The only values a request can carry (CG4)."""

    params: Mapping[str, JsonValue] | None = None
    """The kind's validated params, as JSON (``model_dump(mode="json")``)."""
    item: JsonValue = None
    has_item: bool = False
    """``forEach``: the current item of the list."""
    cursor_since: datetime | None = None
    page_size: int | None = None
    action_id: str | None = None
    action_params_type: str | None = None
    query_kind: str | None = None
    declared: Mapping[str, str] = field(default_factory=dict)
    """A script's values for the request's declared params, already checked."""
    instance: Mapping[str, str] = field(default_factory=dict)
    """The instance's non-secret attributes."""

    def __repr__(self) -> str:
        return "Inputs()"


@dataclass(frozen=True, repr=False)
class RenderedRequest:
    """One request, ready for the transport. Its ``repr`` names the request only."""

    name: str
    method: Method
    effect: RequestEffect
    path: str
    query: dict[str, str]
    headers: dict[str, str]
    body: JsonValue
    has_body: bool

    def __repr__(self) -> str:
        return f"RenderedRequest({self.name!r}, {self.method.value}, {self.effect.value})"


class _Absent:
    """No value for a placeholder."""


ABSENT: Final = _Absent()


def _walk(value: JsonValue, path: tuple[str, ...]) -> JsonValue | _Absent:
    for key in path:
        if not isinstance(value, dict) or key not in value:
            return ABSENT
        value = value[key]
    return value


def resolve(placeholder: Placeholder, inputs: Inputs) -> Value:
    """The value of one placeholder; ``input_refused`` when there is none."""
    root, rest = placeholder.root, placeholder.ref[1:]
    found: Value | _Absent
    if root == "params":
        found = ABSENT if inputs.params is None else _walk(dict(inputs.params), rest)
    elif root == "item":
        found = _walk(inputs.item, rest) if inputs.has_item else ABSENT
    elif root == "cursor":
        found = ABSENT if inputs.cursor_since is None else inputs.cursor_since
    elif root == "page":
        found = ABSENT if inputs.page_size is None else inputs.page_size
    elif root == "action":
        chosen = inputs.action_id if rest == ("id",) else inputs.action_params_type
        found = ABSENT if chosen is None else chosen
    elif root == "query":
        found = ABSENT if inputs.query_kind is None else inputs.query_kind
    elif root == "instance":
        attribute = inputs.instance.get(rest[0])
        found = ABSENT if attribute is None else attribute
    elif not rest and root in inputs.declared:
        found = inputs.declared[root]
    else:
        found = ABSENT
    if isinstance(found, _Absent):
        raise RenderRefused(BrokerRefusal.INPUT_REFUSED)
    return found


def _scalar_text(value: Value) -> str:
    """The default encoding in a query, a header or a string: scalars only."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, str | int | float):
        return str(value)
    raise RenderRefused(BrokerRefusal.INPUT_REFUSED)


def _json_compatible(value: Value) -> JsonValue:
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def _aware(value: Value) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise RenderRefused(BrokerRefusal.INPUT_REFUSED)
    return value


def apply_filter(value: Value, name: Filter | None) -> Value:
    """One filter of the closed set. ``None`` leaves the value as it is."""
    if name is None:
        return value
    if name is Filter.SEGMENT:
        if isinstance(value, bool) or not isinstance(value, str | int):
            raise RenderRefused(BrokerRefusal.INPUT_REFUSED)
        text = str(value)
        if text in {"", ".", ".."} or _CONTROL.search(text):
            raise RenderRefused(BrokerRefusal.PATH_REFUSED)
        return quote(text, safe="")
    if name is Filter.QUERY:
        return _scalar_text(value)
    if name is Filter.JSON:
        return _json_compatible(value)
    if name is Filter.ISO8601:
        return _aware(value).isoformat()
    if name is Filter.ODATA_DATETIME:
        return _aware(value).astimezone(UTC).isoformat().replace("+00:00", "Z")
    if name is Filter.ODATA_STRING:
        if not isinstance(value, str):
            raise RenderRefused(BrokerRefusal.INPUT_REFUSED)
        return "'" + value.replace("'", "''") + "'"
    return _entity_key(value)


def _entity_key(value: Value) -> str:
    """The ``entity_key`` filter: the key of an entity id ``<kind>:<key>``."""
    if not isinstance(value, str) or not _ENTITY_ID.fullmatch(value):
        raise RenderRefused(BrokerRefusal.INPUT_REFUSED)
    return value.split(":", 1)[1]


def _placeholder_text(part: Placeholder, inputs: Inputs) -> str:
    value = apply_filter(resolve(part, inputs), part.filter)
    if part.filter is Filter.JSON:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    return _scalar_text(value)


def render_text(template: Template, inputs: Inputs) -> str:
    """A template as text: literals and filtered placeholders, concatenated."""
    return "".join(
        part.text if isinstance(part, LiteralPart) else _placeholder_text(part, inputs)
        for part in template.parts
    )


def render_value(template: Template, inputs: Inputs) -> JsonValue:
    """In a body: a template that is exactly one placeholder keeps the value's JSON type
    (``{{ params | json }}`` is the params object); anything else is text."""
    if len(template.parts) == 1 and isinstance(template.parts[0], Placeholder):
        part = template.parts[0]
        value = apply_filter(resolve(part, inputs), part.filter)
        return copy.deepcopy(_json_compatible(value))
    return render_text(template, inputs)


def check_path(path: str, base_path: str) -> str:
    """CG3: the rendered path stays below the block's base path."""
    lower = path.lower()
    if (
        not path.startswith("/")
        or not _PATH_CHARS.fullmatch(path)
        or any(token in lower for token in REFUSED_IN_PATH)
        or any(segment in {".", ".."} for segment in path.split("/"))
        or posixpath.normpath(path) != (path.rstrip("/") or "/")
        or not (path == base_path or path.startswith(f"{base_path}/"))
    ):
        raise RenderRefused(BrokerRefusal.PATH_REFUSED)
    return path


def render_path(template: Template, base_path: str, inputs: Inputs) -> str:
    """The block's base path plus the request's path; every placeholder one segment."""
    for part in template.placeholders():
        if part.filter is not Filter.SEGMENT:
            raise RenderRefused(BrokerRefusal.PATH_REFUSED)
        if part.root == "instance":
            value = resolve(part, inputs)
            if not isinstance(value, str) or not _INSTANCE_SEGMENT.fullmatch(value):
                raise RenderRefused(BrokerRefusal.PATH_REFUSED)
    if base_path and not _PATH_CHARS.fullmatch(base_path):
        raise RenderRefused(BrokerRefusal.PATH_REFUSED)
    return check_path(base_path + render_text(template, inputs), base_path)


def render_header(name: str, template: Template, inputs: Inputs) -> str:
    if not header_allowed(name):
        raise RenderRefused(BrokerRefusal.HEADER_REFUSED)
    value = render_text(template, inputs)
    if not value or len(value) > MAX_HEADER_VALUE or _CONTROL.search(value):
        raise RenderRefused(BrokerRefusal.HEADER_REFUSED)
    allowed = FIXED_HEADER_VALUES.get(name.lower())
    if allowed is not None and value not in allowed:
        raise RenderRefused(BrokerRefusal.HEADER_REFUSED)
    return value


def render_body(body: BodyTemplate, inputs: Inputs) -> JsonValue:
    if isinstance(body, Template):
        return render_value(body, inputs)
    return {
        name: render_value(value, inputs) if isinstance(value, Template) else list(value.items)
        for name, value in body.items()
    }


def _pointer_tokens(pointer: JsonPointer) -> list[str]:
    return [t.replace("~1", "/").replace("~0", "~") for t in pointer.split("/")[1:]]


def set_pointer(body: JsonValue, pointer: JsonPointer, value: JsonValue) -> JsonValue:
    """Writes the broker's own value (the dry-run flag, the idempotency key) into a body
    object; intermediate objects are created. A body that is not an object is refused."""
    tokens = _pointer_tokens(pointer)
    if not tokens or not isinstance(body, dict):
        raise RenderRefused(BrokerRefusal.DEFINITION_UNSUPPORTED)
    target: dict[str, JsonValue] = body
    for token in tokens[:-1]:
        child = target.setdefault(token, {})
        if not isinstance(child, dict):
            raise RenderRefused(BrokerRefusal.DEFINITION_UNSUPPORTED)
        target = child
    target[tokens[-1]] = value
    return body


TEMPLATE_PARAM: Final = "templateId"
"""The query param that names one of a request's statements (``lakehouse.hunt``)."""
ENTITY_PARAM: Final = "entityId"


def select_statement(spec: RequestSpec, inputs: Inputs) -> tuple[str, StatementTemplate]:
    """The statement a call means: ``params.templateId`` when the request has several or
    the caller names one, else its only statement. An unknown name is ``not_offered``; an
    ``entityId`` of another kind than the statement's ``entityKind`` is ``input_refused``."""
    params = dict(inputs.params or {})
    chosen = params.get(TEMPLATE_PARAM)
    if chosen is None and len(spec.statements) == 1:
        name = next(iter(spec.statements))
    elif isinstance(chosen, str) and chosen in spec.statements:
        name = chosen
    else:
        raise RenderRefused(BrokerRefusal.NOT_OFFERED)
    statement = spec.statements[name]
    entity = params.get(ENTITY_PARAM)
    if statement.entity_kind is not None and (
        not isinstance(entity, str)
        or not _ENTITY_ID.fullmatch(entity)
        or entity.split(":", 1)[0] != statement.entity_kind.value
    ):
        raise RenderRefused(BrokerRefusal.INPUT_REFUSED)
    return name, statement


def render_statement(statement: StatementTemplate, inputs: Inputs) -> dict[str, JsonValue]:
    """The statement's fields of the body: its text exactly as written (whitespace and
    all; a value is never spliced into it) and its named parameters, each rendered as
    text with its SQL type (``{"name", "value", "type"}``, the Statement Execution API)."""
    parameters: list[JsonValue] = []
    for name, param in statement.parameters.items():
        value = render_text(param.value, inputs)
        if _CONTROL.search(value):
            raise RenderRefused(BrokerRefusal.INPUT_REFUSED)
        parameters.append({"name": name, "value": value, "type": param.type.value})
    return {"statement": statement.text, "parameters": parameters}


def render_request(
    spec: RequestSpec,
    *,
    base_path: str,
    inputs: Inputs,
    definition_headers: Mapping[str, Template],
) -> RenderedRequest:
    """Path, query, headers and body of one named request (no auth, no idempotency key,
    no dry-run flag: the broker adds those)."""
    path = render_path(spec.path, base_path, inputs)
    query = {name: render_text(template, inputs) for name, template in spec.query.items()}
    headers: dict[str, str] = {}
    for name, template in (*definition_headers.items(), *spec.headers.items()):
        headers[name] = render_header(name, template, inputs)
    body: JsonValue = None
    if spec.body is not None:
        body = render_body(spec.body, inputs)
    if spec.statements:
        _name, statement = select_statement(spec, inputs)
        if not isinstance(body, dict):
            raise RenderRefused(BrokerRefusal.DEFINITION_UNSUPPORTED)
        body = {**body, **render_statement(statement, inputs)}
    return RenderedRequest(
        name=spec.name,
        method=spec.method,
        effect=spec.effect,
        path=path,
        query=query,
        headers=headers,
        body=body,
        has_body=spec.body is not None,
    )


__all__ = [
    "ABSENT",
    "FIXED_HEADER_VALUES",
    "REFUSED_IN_PATH",
    "Inputs",
    "RenderRefused",
    "RenderedRequest",
    "Value",
    "apply_filter",
    "check_path",
    "header_allowed",
    "render_body",
    "render_header",
    "render_path",
    "render_request",
    "render_statement",
    "render_text",
    "render_value",
    "resolve",
    "select_statement",
    "set_pointer",
]
