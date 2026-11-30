"""The structural diff of two compiled definitions (ADR 0018 section 5, CN-011).

What a reviewer approves is the compiled value, so the diff compares compiled values, not
text. One ``ConnectorDiffLine`` per change, each ``wider``, ``narrower`` or ``both``:

Areas: ``manifest``, ``auth``, ``header``, ``request``, ``mapping``, ``action``, ``query``
and ``limit``; the lines per area and their directions are listed in ``README.md``. Added
is wider, removed narrower, changed both, except where an order exists: ``read`` to
``write``, a lower risk class, a higher blast radius, timeout or limit and ``native`` are
wider; the reverse narrower.

Every action line needs the owner approval (K5), and so does every request line of a
write, of a request an action sends or of a request with named statements (a hunt or
baseline template, LY-032, LY-T10), every effect change, and every auth or header line of
a definition with actions. ``reads_changed`` is true when anything a read sends or maps
changed (health, events, inventory, a query); ``actions_changed`` when an action line is
listed; ``owner_approval_required`` when a line needs it. These three are the input of
``vibesoar_policy.connectors``.

Values are definition content only (methods, path templates, pointers, effects, risk
classes, limits, script paths and hashes). A value that does not fit ``ConnectorDiffValue``
(quotes, ``?``, ``&``, ``=``, ``%``, more than 200 characters) is shown as
``sha256:<16 hex digits>`` of the value.
"""

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from pydantic import BaseModel

from vibesoar_connector_sdk.content.guardrails import DEFAULT_KINDS, KindRegistry, Use, request_uses
from vibesoar_connector_sdk.content.refusals import schema_path
from vibesoar_connector_sdk.plan import (
    CompiledDefinition,
    ConnectorPlan,
    Effect,
    ForEachImplementation,
    RecordMapping,
    RequestImplementation,
    RequestSpec,
    ScriptImplementation,
    SourcePlan,
    Template,
)
from vibesoar_contracts.config import ImpactDirection
from vibesoar_contracts.connector_content import (
    ConnectorDiff,
    ConnectorDiffArea,
    ConnectorDiffLine,
    ConnectorTextDiff,
    DryRunMode,
    risk_rank,
)
from vibesoar_contracts.enums import RiskClass

WIDER, NARROWER, BOTH = ImpactDirection.WIDER, ImpactDirection.NARROWER, ImpactDirection.BOTH
_VALUE = re.compile(r"^[A-Za-z0-9_.,:/\[\]{}|@$ -]{0,200}$")
_FIELD = re.compile(r"^[a-z][A-Za-z0-9]{1,63}$")
_READ_USES = frozenset({Use.HEALTH, Use.EVENTS, Use.INVENTORY, Use.QUERY})
_AREA_ORDER = {area: index for index, area in enumerate(ConnectorDiffArea)}
_Impl = RequestImplementation | ForEachImplementation | ScriptImplementation


@dataclass(frozen=True)
class StructuralDiff:
    lines: tuple[ConnectorDiffLine, ...]
    reads_changed: bool
    actions_changed: bool
    owner_approval_required: bool

    def to_contract(
        self,
        connector_id: str,
        version: int,
        against_version: int,
        text: Iterable[ConnectorTextDiff] = (),
    ) -> ConnectorDiff:
        return ConnectorDiff(
            connector_id=connector_id,
            version=version,
            against_version=against_version,
            lines=list(self.lines),
            text=list(text),
            reads_changed=self.reads_changed,
            actions_changed=self.actions_changed,
            owner_approval_required=self.owner_approval_required,
        )


def diff_value(text: str | None) -> str | None:
    """A compiled value as a diff shows it, or its digest when it does not fit."""
    if text is None:
        return None
    if _VALUE.match(text):
        return text
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _compact(value: BaseModel | Mapping[str, BaseModel] | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, BaseModel):
        data = value.model_dump(mode="json", by_alias=True)
    else:
        data = {key: model.model_dump(mode="json", by_alias=True) for key, model in value.items()}
    return json.dumps(data, sort_keys=True, separators=(",", ":")).replace('"', "")


def _digest(*values: str | None) -> str:
    joined = "\0".join(v or "" for v in values)
    return "sha256:" + hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


def _template(template: Template | None) -> str | None:
    return template.source() if template is not None else None


class _Lines:
    def __init__(self) -> None:
        self.lines: list[ConnectorDiffLine] = []

    def add(
        self,
        area: ConnectorDiffArea,
        path: str,
        before: str | None,
        after: str | None,
        *,
        direction: ImpactDirection | None = None,
        owner: bool = False,
        request_name: str | None = None,
        action_id: str | None = None,
        field: str | None = None,
    ) -> None:
        if before == after:
            return
        shown_before, shown_after = diff_value(before), diff_value(after)
        if shown_before == shown_after:
            shown_before, shown_after = _digest("before", before), _digest("after", after)
        if direction is None:
            direction = WIDER if before is None else NARROWER if after is None else BOTH
        self.lines.append(
            ConnectorDiffLine(
                area=area,
                path=path,
                request_name=request_name,
                action_id=action_id,
                field=field if field is not None and _FIELD.match(field) else None,
                before=shown_before,
                after=shown_after,
                direction=direction,
                owner_approval=owner or area is ConnectorDiffArea.ACTION,
            )
        )

    def mapping(
        self,
        area: ConnectorDiffArea,
        base: tuple[str, ...],
        before: Mapping[str, str | None],
        after: Mapping[str, str | None],
        *,
        owner: bool = False,
    ) -> None:
        for key in sorted(set(before) | set(after)):
            self.add(
                area,
                schema_path(*base, key),
                before.get(key),
                after.get(key),
                owner=owner,
                field=key if area is ConnectorDiffArea.MAPPING else None,
            )


def _has_actions(*definitions: CompiledDefinition) -> bool:
    return any(d.connector is not None and d.connector.actions for d in definitions)


def _action_requests(compiled: CompiledDefinition) -> dict[str, set[str]]:
    """Request names to the actions that send them."""
    found: dict[str, set[str]] = {}
    for name, uses in request_uses(compiled).items():
        for use in uses:
            if use.use not in _READ_USES and use.owner is not None:
                found.setdefault(name, set()).add(use.owner)
    return found


def _request_fields(request: RequestSpec) -> dict[str, str | None]:
    fields: dict[str, str | None] = {
        "effect": request.effect.value,
        "method": request.method.value,
        "path": request.path.source(),
        "response": _compact(request.response),
        "paging": _compact(request.paging),
        "idempotency": _compact(request.idempotency),
        "dryRun": request.native_dry_run_pointer,
    }
    for key, template in request.query.items():
        fields[f"query\0{key}"] = template.source()
    for key, template in request.headers.items():
        fields[f"headers\0{key}"] = template.source()
    if isinstance(request.body, Template):
        fields["body"] = request.body.source()
    elif request.body is not None:
        for key, value in request.body.items():
            fields[f"body\0{key}"] = (
                value.source() if isinstance(value, Template) else json.dumps(list(value.items))
            )
    for key, spec in request.params.items():
        fields[f"params\0{key}"] = _compact(spec)
    for name, statement in request.statements.items():
        at = f"statements\0{name}"
        fields[f"{at}\0text"] = statement.text
        fields[f"{at}\0views"] = ",".join(statement.views)
        fields[f"{at}\0entityKind"] = statement.entity_kind.value if statement.entity_kind else None
        for key, param in statement.parameters.items():
            fields[f"{at}\0parameters\0{key}"] = f"{param.type.value} {param.value.source()}"
    return {k: v for k, v in fields.items() if v is not None}


def _request_summary(request: RequestSpec) -> str:
    return f"{request.method.value} {request.path.source()}"


def _diff_requests(lines: _Lines, before: CompiledDefinition, after: CompiledDefinition) -> None:
    """The owner approves a change to a write, to a request an action sends, and to a
    named statement, which is a template the owner approves on every change (K5, LY-T10)."""
    sent_before, sent_after = _action_requests(before), _action_requests(after)
    for name in sorted(set(before.requests) | set(after.requests)):
        old, new = before.requests.get(name), after.requests.get(name)
        writes = any(r is not None and r.effect is Effect.WRITE for r in (old, new))
        statements = any(r is not None and r.statements for r in (old, new))
        owner = writes or statements or name in sent_before or name in sent_after
        base = ("requests", name)
        if old is None or new is None:
            lines.add(
                ConnectorDiffArea.REQUEST,
                schema_path(*base),
                _request_summary(old) if old else None,
                _request_summary(new) if new else None,
                owner=owner,
                request_name=name,
            )
            continue
        if old.effect is not new.effect:
            direction = WIDER if new.effect is Effect.WRITE else BOTH
            lines.add(
                ConnectorDiffArea.REQUEST,
                schema_path(*base, "effect"),
                old.effect.value,
                new.effect.value,
                direction=direction,
                owner=True,
                request_name=name,
            )
        old_fields, new_fields = _request_fields(old), _request_fields(new)
        for key in sorted((set(old_fields) | set(new_fields)) - {"effect"}):
            lines.add(
                ConnectorDiffArea.REQUEST,
                schema_path(*base, *key.split("\0")),
                old_fields.get(key),
                new_fields.get(key),
                owner=owner,
                request_name=name,
            )


def _record_fields(record: RecordMapping | None) -> dict[str, str | None]:
    if record is None:
        return {}
    return {name: _compact(mapping) for name, mapping in record.fields.items()}


def _diff_reads(
    lines: _Lines,
    block: str,
    old: SourcePlan | ConnectorPlan | None,
    new: SourcePlan | ConnectorPlan | None,
) -> None:
    """A block's ``events`` and ``inventory``: the request and each mapped field."""
    manifest = ConnectorDiffArea.MANIFEST
    for read in ("events", "inventory"):
        old_read = (old.events if read == "events" else old.inventory) if old else None
        new_read = (new.events if read == "events" else new.inventory) if new else None
        lines.add(
            manifest,
            schema_path(block, read, "request"),
            old_read.request if old_read else None,
            new_read.request if new_read else None,
        )
        lines.mapping(
            ConnectorDiffArea.MAPPING,
            (block, read, "record"),
            _record_fields(old_read.record if old_read else None),
            _record_fields(new_read.record if new_read else None),
        )


def _diff_source(lines: _Lines, before: CompiledDefinition, after: CompiledDefinition) -> None:
    old, new = before.source, after.source
    manifest = ConnectorDiffArea.MANIFEST
    lines.add(manifest, "source", "source" if old else None, "source" if new else None)
    if old is None or new is None:
        return
    lines.add(manifest, "source.basePath", old.base_path, new.base_path)
    lines.add(manifest, "source.health.request", old.health, new.health)
    _diff_reads(lines, "source", old, new)


def _effective_risk(
    action_id: str, risk: RiskClass | None, kinds: KindRegistry
) -> RiskClass | None:
    kind = kinds.actions.get(action_id)
    return risk if risk is not None else (kind.risk_floor if kind else None)


def _ordered(
    lines: _Lines,
    path: str,
    action_id: str,
    old: int | None,
    new: int | None,
) -> None:
    """A limit: lower is narrower; ``None`` (no limit) is the widest."""
    if old == new:
        return
    if old is None or new is None:
        direction = NARROWER if old is None else WIDER
    else:
        direction = NARROWER if new < old else WIDER
    lines.add(
        ConnectorDiffArea.ACTION,
        path,
        str(old) if old is not None else "none",
        str(new) if new is not None else "none",
        direction=direction,
        action_id=action_id,
    )


def _sends(compiled: CompiledDefinition, base_path: str, implementation: _Impl) -> str:
    """A digest of everything an action's requests send: the request specs, the base path,
    the definition headers and the auth."""
    specs = {
        name: compiled.requests[name].model_dump(mode="json", by_alias=True)
        for name in implementation.request_names()
        if name in compiled.requests
    }
    data = {
        "basePath": base_path,
        "headers": {k: v.source() for k, v in compiled.headers.items()},
        "auth": compiled.auth.model_dump(mode="json", by_alias=True),
        "requests": specs,
    }
    return _digest(json.dumps(data, sort_keys=True))


def _diff_actions(
    lines: _Lines, before: CompiledDefinition, after: CompiledDefinition, kinds: KindRegistry
) -> None:
    old_actions = before.connector.actions if before.connector else {}
    new_actions = after.connector.actions if after.connector else {}
    old_base = before.connector.base_path if before.connector else ""
    new_base = after.connector.base_path if after.connector else ""
    action = ConnectorDiffArea.ACTION
    for action_id in sorted(set(old_actions) | set(new_actions)):
        old, new = old_actions.get(action_id), new_actions.get(action_id)
        base = ("connector", "actions", action_id)
        if old is None or new is None:
            lines.add(
                action,
                schema_path(*base),
                old.kind if old else None,
                new.kind if new else None,
                action_id=action_id,
            )
            continue
        lines.add(
            action, schema_path(*base, "implementation"), old.kind, new.kind, action_id=action_id
        )
        if not isinstance(old, ScriptImplementation) and not isinstance(new, ScriptImplementation):
            lines.add(
                action, schema_path(*base, "request"), old.request, new.request, action_id=action_id
            )
        old_each = ".".join(old.for_each) if isinstance(old, ForEachImplementation) else None
        new_each = ".".join(new.for_each) if isinstance(new, ForEachImplementation) else None
        lines.add(action, schema_path(*base, "forEach"), old_each, new_each, action_id=action_id)
        old_script = old if isinstance(old, ScriptImplementation) else None
        new_script = new if isinstance(new, ScriptImplementation) else None
        lines.add(
            action,
            schema_path(*base, "script"),
            old_script.script if old_script else None,
            new_script.script if new_script else None,
            action_id=action_id,
        )
        lines.add(
            action,
            schema_path(*base, "scriptSha256"),
            old_script.script_sha256 if old_script else None,
            new_script.script_sha256 if new_script else None,
            action_id=action_id,
        )
        old_uses = set(old_script.uses) if old_script else set()
        new_uses = set(new_script.uses) if new_script else set()
        for name in sorted(old_uses ^ new_uses):
            lines.add(
                action,
                schema_path(*base, "uses", name),
                name if name in old_uses else None,
                name if name in new_uses else None,
                action_id=action_id,
            )
        _diff_effective(lines, base, action_id, old, new, kinds)
        lines.add(
            action,
            schema_path(*base, "requests"),
            _sends(before, old_base, old),
            _sends(after, new_base, new),
            direction=BOTH,
            action_id=action_id,
        )


def _diff_effective(
    lines: _Lines,
    base: tuple[str, ...],
    action_id: str,
    old: _Impl,
    new: _Impl,
    kinds: KindRegistry,
) -> None:
    """The effective values: the definition's own, or the kind's floor and ceilings."""
    kind = kinds.actions.get(action_id)
    old_risk = _effective_risk(action_id, old.risk_class, kinds)
    new_risk = _effective_risk(action_id, new.risk_class, kinds)
    if old_risk != new_risk:
        direction = BOTH
        if old_risk is not None and new_risk is not None:
            direction = NARROWER if risk_rank(new_risk) > risk_rank(old_risk) else WIDER
        lines.add(
            ConnectorDiffArea.ACTION,
            schema_path(*base, "riskClass"),
            old_risk.value if old_risk else None,
            new_risk.value if new_risk else None,
            direction=direction,
            action_id=action_id,
        )
    ceiling = kind.blast_radius_ceiling if kind else None
    _ordered(
        lines,
        schema_path(*base, "blastRadiusLimit"),
        action_id,
        old.blast_radius_limit if old.blast_radius_limit is not None else ceiling,
        new.blast_radius_limit if new.blast_radius_limit is not None else ceiling,
    )
    timeout_ceiling = kind.timeout_ceiling_seconds if kind else None
    _ordered(
        lines,
        schema_path(*base, "timeoutSeconds"),
        action_id,
        old.timeout_seconds if old.timeout_seconds is not None else timeout_ceiling,
        new.timeout_seconds if new.timeout_seconds is not None else timeout_ceiling,
    )
    lines.add(
        ConnectorDiffArea.ACTION,
        schema_path(*base, "dryRun"),
        old.dry_run_mode.value,
        new.dry_run_mode.value,
        direction=NARROWER if new.dry_run_mode is DryRunMode.PREVIEW else WIDER,
        action_id=action_id,
    )


def _diff_connector(lines: _Lines, before: CompiledDefinition, after: CompiledDefinition) -> None:
    old, new = before.connector, after.connector
    manifest = ConnectorDiffArea.MANIFEST
    owner = _has_actions(before, after)
    lines.add(
        manifest,
        "connector",
        "connector" if old else None,
        "connector" if new else None,
        owner=owner,
    )
    if old is not None and new is not None:
        lines.add(manifest, "connector.basePath", old.base_path, new.base_path, owner=owner)
        lines.add(manifest, "connector.health.request", old.health, new.health)
        _diff_reads(lines, "connector", old, new)
    lines.mapping(
        ConnectorDiffArea.QUERY,
        ("connector", "queries"),
        dict(old.queries) if old else {},
        dict(new.queries) if new else {},
    )


def _read_digests(compiled: CompiledDefinition) -> dict[str, str]:
    """One digest per read entry point: what it sends and how it maps."""
    common = json.dumps(
        {
            "headers": {k: v.source() for k, v in compiled.headers.items()},
            "auth": compiled.auth.model_dump(mode="json", by_alias=True),
            "limits": compiled.limits.model_dump(mode="json", by_alias=True),
        },
        sort_keys=True,
    )

    def entry(base_path: str, request: str, extra: str = "") -> str:
        spec = compiled.requests.get(request)
        dumped = spec.model_dump(mode="json", by_alias=True) if spec else None
        return _digest(common, base_path, json.dumps(dumped, sort_keys=True), extra)

    digests: dict[str, str] = {}
    source = compiled.source
    if source is not None:
        digests["source.health"] = entry(source.base_path, source.health)
        for name, read in (("events", source.events), ("inventory", source.inventory)):
            if read is not None:
                mapping = json.dumps(read.record.model_dump(mode="json"), sort_keys=True)
                digests[f"source.{name}"] = entry(source.base_path, read.request, mapping)
    connector = compiled.connector
    if connector is not None:
        if connector.health is not None:
            digests["connector.health"] = entry(connector.base_path, connector.health)
        for name, read in (("events", connector.events), ("inventory", connector.inventory)):
            if read is not None:
                mapping = json.dumps(read.record.model_dump(mode="json"), sort_keys=True)
                digests[f"connector.{name}"] = entry(connector.base_path, read.request, mapping)
        for name, request in connector.queries.items():
            digests[f"query.{name}"] = entry(connector.base_path, request)
    return digests


def structural_diff(
    before: CompiledDefinition, after: CompiledDefinition, *, kinds: KindRegistry = DEFAULT_KINDS
) -> StructuralDiff:
    """The structural diff from ``before`` (PROD, or an earlier version) to ``after``."""
    if before.id != after.id:
        msg = "a structural diff compares two versions of one connector"
        raise ValueError(msg)
    lines = _Lines()
    owner = _has_actions(before, after)
    manifest = ConnectorDiffArea.MANIFEST
    lines.add(manifest, "product", before.product, after.product)
    old_caps, new_caps = (
        {c.value for c in before.capabilities},
        {c.value for c in after.capabilities},
    )
    for capability in sorted(old_caps ^ new_caps):
        lines.add(
            manifest,
            "capabilities",
            capability if capability in old_caps else None,
            capability if capability in new_caps else None,
        )
    auth = ConnectorDiffArea.AUTH
    lines.add(auth, "auth.scheme", before.auth.scheme.value, after.auth.scheme.value, owner=owner)
    lines.add(auth, "auth.slot", before.auth.slot, after.auth.slot, owner=owner)
    lines.add(auth, "auth.header", before.auth.header, after.auth.header, owner=owner)
    lines.mapping(
        ConnectorDiffArea.HEADER,
        ("headers",),
        {k: _template(v) for k, v in before.headers.items()},
        {k: _template(v) for k, v in after.headers.items()},
        owner=owner,
    )
    _diff_source(lines, before, after)
    _diff_connector(lines, before, after)
    _diff_requests(lines, before, after)
    _diff_actions(lines, before, after, kinds)
    for key, old_limit, new_limit in (
        ("pageSize", before.limits.page_size, after.limits.page_size),
        ("maxPages", before.limits.max_pages, after.limits.max_pages),
    ):
        if old_limit != new_limit:
            lines.add(
                ConnectorDiffArea.LIMIT,
                f"limits.{key}",
                str(old_limit),
                str(new_limit),
                direction=NARROWER if new_limit < old_limit else WIDER,
            )
    ordered = sorted(lines.lines, key=lambda line: (_AREA_ORDER[line.area], line.path))
    return StructuralDiff(
        lines=tuple(ordered),
        reads_changed=_read_digests(before) != _read_digests(after),
        actions_changed=any(line.area is ConnectorDiffArea.ACTION for line in ordered),
        owner_approval_required=any(line.owner_approval for line in ordered),
    )
