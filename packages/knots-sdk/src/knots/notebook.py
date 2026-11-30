"""A flow notebook as KNOTS reads it: cells, the ``parameters`` cell, its metadata, the
static checks, and the layout used to measure line coverage of every code cell.

A notebook of ADR 0021 (``metadata.knots.kind``, NB-010) is read by
:meth:`Notebook.knots_meta` (the structural floor of
``vibesoar_contracts.notebooks.NotebookMeta``; the sync validates the full model) and
linted by :meth:`Notebook.problems`: the file prefix against the kind
(``kind_mismatch``), every ``knots.fetch`` call (and every ``ctx.request`` of an Act
notebook) naming a declared request as a string literal (``request_name_not_literal``,
``request_undeclared``), and literal datasets of ``knots.read`` and ``knots.emit``
against the declared inputs and outputs (``input_undeclared``, ``output_undeclared``).

Standard library only (also imported inside the sandbox). The file format is Jupyter's
nbformat 4 JSON; only what KNOTS needs is read, everything else is ignored.
"""

import ast
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import CodeType
from typing import Final

from knots._backend import Declared, Json, JsonObject
from knots.protocol import Kind

MAX_NOTEBOOK_BYTES: Final = 2 * 1024 * 1024
MAX_CELLS: Final = 500
MAX_CELL_TEXT: Final = 100_000
PARAMETERS_TAG: Final = "parameters"
DATA_STAGES: Final = frozenset({"ingest", "normalise", "enrich", "correlate", "route"})
DECISION_STAGES: Final = frozenset({"detect", "score", "assess", "triage"})
STAGES: Final = DATA_STAGES | DECISION_STAGES
RETIRED_STAGES: Final = frozenset({"ingest"})
"""Stages a new flow may not have (ADR 0019, LAYERS L2): ``ingest`` is Silver like
``normalise``; the sync refuses a new flow with it (``stage_retired``) and :meth:`Notebook.lint`
reports it, so ``make flow-test`` says so at once. ``vibesoar_contracts.flows.RETIRED_STAGES``
is the source of truth; this copy keeps the module free of imports."""
CLASSIFICATIONS: Final = ("internal", "confidential", "cid")
SLUG: Final = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")

ALLOWED_IMPORTS: Final = frozenset(
    {
        "base64",
        "collections",
        "dataclasses",
        "datetime",
        "decimal",
        "enum",
        "functools",
        "hashlib",
        "ipaddress",
        "itertools",
        "json",
        "knots",
        "math",
        "operator",
        "pydantic",
        "re",
        "statistics",
        "string",
        "textwrap",
        "typing",
        "unicodedata",
        "uuid",
    }
)
"""Top-level modules a flow may import: the SDK, Pydantic and pure standard library
modules. The sandbox enforces the real limits; this check keeps flows to the SDK."""
FORBIDDEN_KNOTS: Final = frozenset(
    {
        "knots.sandbox",
        "knots.repository",
        "knots.testing",
        "knots.decisions",
        "knots.scenario",
        "knots.kernel",
        "knots.datasets",
    }
)

CAPABILITIES: Final = frozenset(
    {"detection", "orchestration", "firewall_policy", "identity", "ueba", "sandbox", "ticketing"}
)
"""``vibesoar_contracts.enums.Capability`` (a copy; a test keeps them equal)."""
KIND_PREFIXES: Final[Mapping[Kind, str]] = {
    Kind.BRONZE_INTAKE: "bronze-",
    Kind.BRONZE_REQUESTS: "bronze-",
    Kind.SILVER: "silver-",
    Kind.GOLD: "gold",
    Kind.DECIDE: "decide-",
    Kind.ACT: "act-",
    Kind.ENRICH: "enrich-",
}
"""``vibesoar_contracts.notebooks.KIND_PREFIXES`` (a copy; a test keeps them equal)."""
REQUESTS_SUFFIX: Final = "-requests"
NAME: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
"""A request name or a query kind."""
DATASET: Final = re.compile(
    r"^(bronze\.[a-z][a-z0-9_-]{1,63}|silver\.[a-z][a-z0-9_]{1,63}"
    r"|gold\.[a-z][a-z_]{1,30}\.[a-z][a-z0-9_]{1,63})$"
)
"""``vibesoar_contracts.notebooks.DatasetRef``."""
FETCH: Final = "fetch"
READ: Final = "read"
EMIT: Final = "emit"


def kind_of_stem(stem: str) -> Kind | None:
    """The kind a file name stem says (``vibesoar_contracts.notebooks.kind_of_stem``)."""
    if stem == KIND_PREFIXES[Kind.GOLD]:
        return Kind.GOLD
    if stem.startswith("bronze-"):
        rest = stem.removeprefix("bronze-")
        if rest.endswith(REQUESTS_SUFFIX) and len(rest) > len(REQUESTS_SUFFIX):
            return Kind.BRONZE_REQUESTS
        return Kind.BRONZE_INTAKE if rest else None
    for kind in (Kind.SILVER, Kind.DECIDE, Kind.ACT, Kind.ENRICH):
        prefix = KIND_PREFIXES[kind]
        if stem.startswith(prefix) and len(stem) > len(prefix):
            return kind
    return None


def act_stem(source: str, action: str) -> str:
    """ND15: ``act-<source>-<action id with "." and "_" as "-">``."""
    return f"act-{source}-{action.replace('.', '-').replace('_', '-')}"


def expected_stem(meta: "KnotsMeta") -> str | None:
    """The stem the kind and source dictate, where they dictate one (ND14, ND15)."""
    source = meta.source or ""
    if meta.kind is Kind.BRONZE_INTAKE:
        return f"bronze-{source}"
    if meta.kind is Kind.BRONZE_REQUESTS:
        return f"bronze-{source}{REQUESTS_SUFFIX}"
    if meta.kind is Kind.SILVER:
        return f"silver-{source}"
    if meta.kind is Kind.GOLD:
        return "gold"
    if meta.kind is Kind.ACT and meta.action is not None:
        return act_stem(source, meta.action)
    return None


class NotebookError(ValueError):
    """The notebook cannot be read. The message names cells and lines, never content."""


class ParameterError(ValueError):
    def __init__(self, name: str, problem: str) -> None:
        super().__init__(f"parameter {name}: {problem}")
        self.name = name
        self.problem = problem


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Cell:
    index: int
    cell_type: str
    source: str
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class FlowMeta:
    """``metadata.knots`` of the notebook: how the flow presents itself."""

    name: str
    stage: str
    source_id: str | None = None
    description: str = ""
    max_classification: str = "internal"
    """The highest classification the flow's lookups may return in PROD
    (``metadata.knots.maxClassification``); TEST lookups are always ``internal``."""
    decision_point: str | None = None
    """Decision flows only (``metadata.knots.decisionPoint``): the decision it makes."""


@dataclass(frozen=True)
class KnotsMeta:
    """``metadata.knots`` of a notebook of ADR 0021: the structural floor of
    ``vibesoar_contracts.notebooks.NotebookMeta`` that the SDK needs (the sync validates
    the full model, NB-011 the requests)."""

    kind: Kind
    capability: str
    source: str | None = None
    inputs: tuple[tuple[str, str | None], ...] = ()
    outputs: tuple[str, ...] = ()
    requests: Mapping[str, JsonObject] = field(default_factory=dict)
    query_kinds: tuple[str, ...] = ()
    decision_point: str | None = None
    action: str | None = None
    max_classification: str = CLASSIFICATIONS[0]
    """``metadata.knots.maxClassification`` (Silver, Enrich, Decide): the PROD lookup cap."""

    def declared(self) -> Declared:
        """What the host tells the kernel in ``hello``."""
        return Declared(
            kind=self.kind,
            requests=frozenset(self.requests),
            inputs=frozenset(self.inputs),
            outputs=frozenset(self.outputs),
        )


@dataclass(frozen=True)
class LintProblem:
    """One problem of :meth:`Notebook.problems`: where (a cell and line, or the metadata
    path), a code where the contract has one, and a message without content."""

    message: str
    code: str | None = None
    cell: int | None = None
    line: int | None = None

    def __str__(self) -> str:
        if self.cell is None:
            return self.message
        return f"cell {self.cell}: line {self.line}: {self.message}"


@dataclass(frozen=True)
class Script:
    """Every code cell, one after the other, as one Python file: line ``n`` of the file
    is a line of exactly one cell, so coverage of the file is coverage of the cells."""

    text: str
    starts: tuple[tuple[int, int, int], ...]
    """``(cell index, first line, line count)`` per code cell, lines 1-based."""

    def locate(self, line: int) -> tuple[int, int]:
        """``(cell index, line in the cell)`` of a line of the script."""
        for index, first, count in self.starts:
            if first <= line < first + count:
                return index, line - first + 1
        msg = f"line {line} is outside every cell"
        raise NotebookError(msg)


def _source(raw: object, index: int) -> str:
    if isinstance(raw, str):
        text = raw
    elif isinstance(raw, list) and all(isinstance(part, str) for part in raw):
        text = "".join(part for part in raw if isinstance(part, str))
    else:
        msg = f"cell {index}: source is not text"
        raise NotebookError(msg)
    if len(text) > MAX_CELL_TEXT:
        msg = f"cell {index}: too long"
        raise NotebookError(msg)
    return text


def _tags(metadata: object) -> tuple[str, ...]:
    if not isinstance(metadata, dict):
        return ()
    tags = metadata.get("tags")
    if not isinstance(tags, list):
        return ()
    return tuple(t for t in tags if isinstance(t, str))


def _json_type(value: Json) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


@dataclass(frozen=True)
class Notebook:
    cells: tuple[Cell, ...]
    metadata: JsonObject = field(default_factory=dict)

    @classmethod
    def parse(cls, data: bytes) -> "Notebook":
        if len(data) > MAX_NOTEBOOK_BYTES:
            msg = "the notebook is too large"
            raise NotebookError(msg)
        try:
            raw: object = json.loads(data)
        except (ValueError, RecursionError):
            msg = "the notebook is not JSON"
            raise NotebookError(msg) from None
        if not isinstance(raw, dict) or raw.get("nbformat") != 4:
            msg = "the notebook is not nbformat 4"
            raise NotebookError(msg)
        cells_raw = raw.get("cells")
        if not isinstance(cells_raw, list) or len(cells_raw) > MAX_CELLS:
            msg = "the notebook has no cell list or too many cells"
            raise NotebookError(msg)
        cells: list[Cell] = []
        for index, cell in enumerate(cells_raw):
            if not isinstance(cell, dict):
                msg = f"cell {index}: not an object"
                raise NotebookError(msg)
            kind = cell.get("cell_type")
            if kind not in ("code", "markdown", "raw"):
                msg = f"cell {index}: unknown cell type"
                raise NotebookError(msg)
            cells.append(
                Cell(
                    index,
                    str(kind),
                    _source(cell.get("source"), index),
                    _tags(cell.get("metadata")),
                )
            )
        metadata = raw.get("metadata")
        meta: JsonObject = {}
        if isinstance(metadata, dict):
            parsed: Json = json.loads(json.dumps(metadata))
            if isinstance(parsed, dict):
                meta = parsed
        return cls(tuple(cells), meta)

    @property
    def code_cells(self) -> list[Cell]:
        return [c for c in self.cells if c.cell_type == "code"]

    @property
    def parameters_cell(self) -> Cell | None:
        return next((c for c in self.code_cells if PARAMETERS_TAG in c.tags), None)

    def flow_meta(self) -> FlowMeta:
        knots = self.metadata.get("knots")
        if not isinstance(knots, dict):
            msg = "metadata.knots is missing"
            raise NotebookError(msg)
        name, stage = knots.get("name"), knots.get("stage")
        source, description = knots.get("sourceId"), knots.get("description", "")
        cap = knots.get("maxClassification", "internal")
        if cap not in CLASSIFICATIONS:
            msg = "metadata.knots.maxClassification is not a classification"
            raise NotebookError(msg)
        if not isinstance(name, str) or not 1 <= len(name) <= 200:
            msg = "metadata.knots.name is missing or too long"
            raise NotebookError(msg)
        if stage not in STAGES:
            msg = "metadata.knots.stage is not a flow stage"
            raise NotebookError(msg)
        if source is not None and (not isinstance(source, str) or not SLUG.match(source)):
            msg = "metadata.knots.sourceId is not a connector id"
            raise NotebookError(msg)
        if not isinstance(description, str) or len(description) > 2000:
            msg = "metadata.knots.description is not text of at most 2000 characters"
            raise NotebookError(msg)
        point = knots.get("decisionPoint")
        if (stage in DECISION_STAGES) != (point is not None):
            msg = "metadata.knots.decisionPoint is set exactly for decision flows"
            raise NotebookError(msg)
        if point is not None and (
            not isinstance(point, str) or not SLUG.match(point) or source is not None
        ):
            msg = "metadata.knots.decisionPoint is a decision point, without a sourceId"
            raise NotebookError(msg)
        return FlowMeta(
            name=name,
            stage=str(stage),
            source_id=source,
            description=description,
            max_classification=str(cap),
            decision_point=point,
        )

    def max_classification(self) -> str:
        """The highest classification the notebook's PROD lookups may return: a flow's
        ``metadata.knots.maxClassification``; a notebook of ADR 0021 runs on the flow
        runtime (Silver, Enrich and Decide, ND10, ND13) with its own
        ``metadata.knots.maxClassification``, ``internal`` without one."""
        if self.is_knots_notebook:
            return self.knots_meta().max_classification
        return self.flow_meta().max_classification

    @property
    def is_knots_notebook(self) -> bool:
        """``metadata.knots`` names a ``kind``: a notebook of ADR 0021, not a flow."""
        knots = self.metadata.get("knots")
        return isinstance(knots, dict) and "kind" in knots

    def knots_meta(self) -> KnotsMeta:
        """``metadata.knots`` of a notebook of ADR 0021. The messages name metadata paths,
        never values."""
        knots = self.metadata.get("knots")
        if not isinstance(knots, dict):
            msg = "metadata.knots is missing"
            raise NotebookError(msg)
        try:
            kind = Kind(str(knots.get("kind")))
        except ValueError:
            msg = "metadata.knots.kind is not a notebook kind"
            raise NotebookError(msg) from None
        capability = knots.get("capability")
        if capability not in CAPABILITIES:
            msg = "metadata.knots.capability is not a capability"
            raise NotebookError(msg)
        source = knots.get("source")
        if source is not None and (not isinstance(source, str) or not SLUG.match(source)):
            msg = "metadata.knots.source is not a connector id"
            raise NotebookError(msg)
        inputs: list[tuple[str, str | None]] = []
        for index, entry in enumerate(_list(knots, "inputs")):
            dataset = entry.get("dataset") if isinstance(entry, dict) else None
            narrow = entry.get("source") if isinstance(entry, dict) else None
            if not isinstance(dataset, str) or not DATASET.match(dataset):
                msg = f"metadata.knots.inputs.{index}.dataset is not a dataset"
                raise NotebookError(msg)
            if narrow is not None and (not isinstance(narrow, str) or not SLUG.match(narrow)):
                msg = f"metadata.knots.inputs.{index}.source is not a connector id"
                raise NotebookError(msg)
            inputs.append((dataset, narrow))
        outputs: list[str] = []
        for index, output in enumerate(_list(knots, "outputs")):
            if not isinstance(output, str) or not DATASET.match(output):
                msg = f"metadata.knots.outputs.{index} is not a dataset"
                raise NotebookError(msg)
            outputs.append(output)
        raw_requests = knots.get("requests", {})
        if not isinstance(raw_requests, dict):
            msg = "metadata.knots.requests is not an object"
            raise NotebookError(msg)
        requests: dict[str, JsonObject] = {}
        for name, declaration in raw_requests.items():
            if not NAME.match(name) or not isinstance(declaration, dict):
                msg = "metadata.knots.requests has a name that is not a request name"
                raise NotebookError(msg)
            requests[name] = declaration
        query_kinds: list[str] = []
        for index, query in enumerate(_list(knots, "queryKinds")):
            if not isinstance(query, str) or not NAME.match(query):
                msg = f"metadata.knots.queryKinds.{index} is not a query kind"
                raise NotebookError(msg)
            query_kinds.append(query)
        point, action = knots.get("decisionPoint"), knots.get("action")
        if point is not None and (not isinstance(point, str) or not SLUG.match(point)):
            msg = "metadata.knots.decisionPoint is not a decision point"
            raise NotebookError(msg)
        if action is not None and (not isinstance(action, str) or len(action) > 100):
            msg = "metadata.knots.action is not an action id"
            raise NotebookError(msg)
        cap = knots.get("maxClassification", CLASSIFICATIONS[0])
        if cap not in CLASSIFICATIONS:
            msg = "metadata.knots.maxClassification is not a classification"
            raise NotebookError(msg)
        return KnotsMeta(
            kind=kind,
            capability=str(capability),
            source=source,
            inputs=tuple(inputs),
            outputs=tuple(outputs),
            requests=requests,
            query_kinds=tuple(query_kinds),
            decision_point=point,
            action=action,
            max_classification=str(cap),
        )

    def parameter_defaults(self) -> dict[str, Json]:
        """The names the ``parameters`` cell assigns and their default values. The cell
        may contain only ``name = <literal>`` (optionally annotated)."""
        cell = self.parameters_cell
        if cell is None:
            return {}
        try:
            tree = ast.parse(cell.source)
        except SyntaxError as error:
            msg = f"cell {cell.index}: syntax error on line {error.lineno}"
            raise NotebookError(msg) from None
        defaults: dict[str, Json] = {}
        for node in tree.body:
            target: ast.expr | None
            value: ast.expr | None
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, value = node.targets[0], node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                target, value = node.target, node.value
            else:
                msg = f"cell {cell.index}: line {node.lineno} is not a parameter assignment"
                raise NotebookError(msg)
            if not isinstance(target, ast.Name) or target.id.startswith("_"):
                msg = f"cell {cell.index}: line {node.lineno} does not assign a public name"
                raise NotebookError(msg)
            try:
                literal = ast.literal_eval(value)
                default: Json = json.loads(json.dumps(literal, allow_nan=False))
            except (ValueError, TypeError, SyntaxError, RecursionError):
                msg = f"cell {cell.index}: line {node.lineno} is not a JSON literal"
                raise NotebookError(msg) from None
            defaults[target.id] = default
        return defaults

    def check_parameters(self, given: JsonObject) -> JsonObject:
        """``given`` checked against the ``parameters`` cell: only names it assigns, each
        with the JSON type of its default. Returns a plain JSON copy."""
        defaults = self.parameter_defaults()
        checked: JsonObject = {}
        for name, value in given.items():
            if name not in defaults:
                raise ParameterError(name, "not declared in the parameters cell")
            expected, got = _json_type(defaults[name]), _json_type(value)
            if defaults[name] is not None and expected != got:
                raise ParameterError(name, f"expected {expected}, got {got}")
            parsed: Json = json.loads(json.dumps(value, allow_nan=False))
            checked[name] = parsed
        return checked

    def lint(self, stem: str | None = None) -> list[str]:
        """Static problems: syntax errors (IPython magics and shell escapes are not Python,
        so they are syntax errors too), imports outside :data:`ALLOWED_IMPORTS`, and a
        retired stage (:data:`RETIRED_STAGES`). Names cells and lines, never content.

        For a notebook of ADR 0021 (``metadata.knots.kind``) also the checks of
        :meth:`problems`; ``stem`` is the file name without ``.ipynb``, for the prefix.

        The structural floor of :mod:`knots.lint` (its rules that no waiver lifts), in the
        words these checks had before they were rules; :func:`knots.lint.lint_notebook`
        gives the findings with their rule ids and fixes."""
        from knots.lint import lint_notebook

        return [
            str(f.legacy)
            for f in lint_notebook(self, stem)
            if f.legacy is not None and not f.waivable
        ]

    def problems(self, stem: str | None = None) -> list[LintProblem]:
        """The checks of a notebook of ADR 0021, with their codes: the metadata, the file
        prefix against the kind (``kind_mismatch``), and the names its calls use."""
        from knots.lint import notebook_content
        from knots.lint._knots import knots_hits

        units = notebook_content(self, stem).units
        return [h.legacy for h in knots_hits(self, stem, units) if h.legacy is not None]

    def script(self) -> Script:
        lines: list[str] = []
        starts: list[tuple[int, int, int]] = []
        for cell in self.code_cells:
            cell_lines = cell.source.splitlines() or [""]
            starts.append((cell.index, len(lines) + 1, len(cell_lines)))
            lines.extend(cell_lines)
        return Script("\n".join(lines) + "\n", tuple(starts))

    def code_objects(self, filename: str) -> list[tuple[int, CodeType]]:
        """``(cell index, code)`` of every code cell, compiled at its lines of
        :meth:`script` under ``filename``: coverage and tracebacks of the cells are those
        of the script file."""
        starts = self.script().starts
        return [
            (cell.index, compile("\n" * (first - 1) + cell.source, filename, "exec"))
            for cell, (_, first, _) in zip(self.code_cells, starts, strict=True)
        ]

    def script_name(self) -> str:
        """The file name the coverage script of this notebook gets."""
        return f"flow_{sha256(self.script().text.encode())[:16]}.py"


def _list(knots: JsonObject, key: str) -> list[Json]:
    value = knots.get(key, [])
    if not isinstance(value, list):
        msg = f"metadata.knots.{key} is not a list"
        raise NotebookError(msg)
    return value
