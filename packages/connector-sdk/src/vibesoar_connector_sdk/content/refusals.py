"""The closed catalog of refusals of a connector definition (CN-011).

Every refusal names a schema path (``requests.alerts.path``), a reason code from
``RefusalReason`` and, where a guardrail of ADR 0018 section 6 is the reason, its id
(``CG3``). Never a value: a path is built from the keys of the document only, and a key
outside ``[A-Za-z0-9_.-]`` is written with ``_`` in its place, so a look-alike key cannot
smuggle text into a report (NFR-07, CG16).
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum

from vibesoar_contracts.connector_content import ConnectorCheckKind, ConnectorFailure

ROOT_PATH = "document"
"""The path of a refusal that concerns the document as a whole (its size, its syntax)."""
MAX_PATH_LENGTH = 300
MAX_MESSAGE_REFUSALS = 10


class Guardrail(StrEnum):
    """The static guardrails of the suite (ADR 0018 section 6)."""

    CG1 = "CG1"
    """Secrets only through the provider: closed schemes, a slot, no key in a URL."""
    CG3 = "CG3"
    """Paths stay below the base path."""
    CG4 = "CG4"
    """Inputs only, headers bounded."""
    CG5 = "CG5"
    """Limits are ceilings."""
    CG6 = "CG6"
    """Retries only when safe: every write says where the product takes the key."""
    CG7 = "CG7"
    """Read mode: reads in read positions; a non-``GET`` read needs the purity proof."""
    CG10 = "CG10"
    """The action contract: known kinds within their floors and ceilings."""
    CG19 = "CG19"
    """Tier 0 stays code."""


class RefusalReason(StrEnum):
    """Why a definition was refused. A closed catalog: reports carry these codes only."""

    TOO_LARGE = "too_large"
    NOT_UTF8 = "not_utf8"
    YAML_SYNTAX = "yaml_syntax"
    YAML_ANCHOR = "yaml_anchor"
    YAML_ALIAS = "yaml_alias"
    YAML_TAG = "yaml_tag"
    YAML_MERGE_KEY = "yaml_merge_key"
    MULTIPLE_DOCUMENTS = "multiple_documents"
    NOT_A_MAPPING = "not_a_mapping"
    DUPLICATE_KEY = "duplicate_key"
    KEY_NOT_STRING = "key_not_string"
    NON_ASCII_KEY = "non_ascii_key"
    """A key outside printable ASCII, such as a Unicode look-alike action id (CN-T4)."""
    AMBIGUOUS_SCALAR = "ambiguous_scalar"
    """A plain scalar YAML 1.1 and 1.2 read differently (``yes``, ``0777``, ``1:30``,
    ``2026-11-02``, ``.inf``): quote it."""
    NUMBER_TOO_LARGE = "number_too_large"
    CONTROL_CHARACTER = "control_character"
    """A control, format (bidi, zero width), private-use or unassigned character."""
    TOO_DEEP = "too_deep"
    UNKNOWN_KEY = "unknown_key"
    MISSING_KEY = "missing_key"
    WRONG_TYPE = "wrong_type"
    INVALID_VALUE = "invalid_value"
    INVALID_KEY = "invalid_key"
    FILE_NOT_ALLOWED = "file_not_allowed"
    FILE_MISSING = "file_missing"
    FOLDER_TOO_LARGE = "folder_too_large"
    CONTENT_UNREADABLE = "content_unreadable"
    ID_MISMATCH = "id_mismatch"
    SCRIPT_MISSING = "script_missing"
    SCRIPT_TEST_MISSING = "script_test_missing"
    SCRIPT_SHARED = "script_shared"
    SCRIPT_NAME_MISMATCH = "script_name_mismatch"
    FLAT_LAYOUT = "flat_layout"
    """FT-012: a notebook at the flat path of before the move (``capabilities/<c>/<stem>
    .ipynb``); it belongs in its kind's folder (``vs-notebooks move-tiers``)."""
    WRONG_TIER_FOLDER = "wrong_tier_folder"
    """FT-012: a notebook in a folder that is not its kind's (``silver/bronze-x.ipynb``)."""
    TEMPLATE_SYNTAX = "template_syntax"
    TEMPLATE_EMPTY = "template_empty"
    FILTER_UNKNOWN = "filter_unknown"
    FILTER_CHAIN = "filter_chain"
    REQUEST_NOT_DECLARED = "request_not_declared"
    REQUEST_UNUSED = "request_unused"
    POINTER_INVALID = "pointer_invalid"
    MAPPING_FIELD_MISSING = "mapping_field_missing"
    MAPPING_FIELD_UNKNOWN = "mapping_field_unknown"
    BODY_NOT_ALLOWED = "body_not_allowed"
    BLOCK_MISSING = "block_missing"
    PLAN_INVALID = "plan_invalid"
    AUTH_SCHEME_NOT_ALLOWED = "auth_scheme_not_allowed"
    SLOT_INVALID = "slot_invalid"
    AUTH_HEADER_NOT_ALLOWED = "auth_header_not_allowed"
    CREDENTIAL_IN_QUERY = "credential_in_query"
    BASE_PATH_INVALID = "base_path_invalid"
    PATH_TRAVERSAL = "path_traversal"
    PATH_ENCODED = "path_encoded"
    PATH_CHARACTER_NOT_ALLOWED = "path_character_not_allowed"
    PATH_PLACEHOLDER_WITHOUT_SEGMENT = "path_placeholder_without_segment"
    PATH_PLACEHOLDER_NOT_SEGMENT = "path_placeholder_not_segment"
    """A path placeholder that is not a whole segment (``/x{{ id | segment }}``)."""
    PLACEHOLDER_ROOT_NOT_ALLOWED = "placeholder_root_not_allowed"
    PLACEHOLDER_NOT_DECLARED = "placeholder_not_declared"
    INSTANCE_ATTRIBUTE_UNKNOWN = "instance_attribute_unknown"
    PARAMS_FIELD_UNKNOWN = "params_field_unknown"
    HEADER_NOT_ALLOWED = "header_not_allowed"
    HEADER_VALUE_NOT_ALLOWED = "header_value_not_allowed"
    REQUEST_PARAMS_OUTSIDE_SCRIPT = "request_params_outside_script"
    LIMIT_ABOVE_CEILING = "limit_above_ceiling"
    TIMEOUT_ABOVE_CEILING = "timeout_above_ceiling"
    IDEMPOTENCY_UNDECLARED = "idempotency_undeclared"
    WRITE_IN_READ_POSITION = "write_in_read_position"
    DRY_RUN_MODE_NOT_ALLOWED = "dry_run_mode_not_allowed"
    UNKNOWN_KIND = "unknown_kind"
    QUERY_KIND_AMBIGUOUS = "query_kind_ambiguous"
    CAPABILITY_NOT_DECLARED = "capability_not_declared"
    RISK_BELOW_FLOOR = "risk_below_floor"
    BLAST_RADIUS_ABOVE_CEILING = "blast_radius_above_ceiling"
    FOR_EACH_NOT_A_LIST = "for_each_not_a_list"
    TAXII_STATUS_NOT_ALLOWED = "taxii_status_not_allowed"
    """``response: { model: taxii_status }`` outside its two positions (AN-034): the write
    request of ``cti.publish_objects`` and the ``GET`` of the query ``cti.status``, both
    with ``mediaType: taxii`` and no paging."""
    TIER0_NOT_CODE = "tier0_not_code"
    CODE_CONNECTOR_ONLY = "code_connector_only"
    STATEMENT_NOT_ONE_SELECT = "statement_not_one_select"
    STATEMENT_SEPARATOR = "statement_separator"
    """A ``;``: a second statement could follow."""
    STATEMENT_COMMENT = "statement_comment"
    STATEMENT_LITERAL = "statement_literal"
    """A string, a quoted identifier or a number outside a percentile: values are named
    parameters only."""
    STATEMENT_INTERPOLATION = "statement_interpolation"
    """``{{``, ``${``, ``?`` or ``%``: anything but a named parameter is interpolation."""
    STATEMENT_CHARACTER_NOT_ALLOWED = "statement_character_not_allowed"
    STATEMENT_KEYWORD_NOT_ALLOWED = "statement_keyword_not_allowed"
    STATEMENT_FUNCTION_NOT_ALLOWED = "statement_function_not_allowed"
    STATEMENT_VIEW_NOT_DECLARED = "statement_view_not_declared"
    """A ``FROM`` or ``JOIN`` outside the statement's declared views."""
    STATEMENT_VIEW_UNUSED = "statement_view_unused"
    STATEMENT_PARAMETER_NOT_DECLARED = "statement_parameter_not_declared"
    STATEMENT_PARAMETER_UNUSED = "statement_parameter_unused"
    HASH_MISMATCH = "hash_mismatch"
    NOT_CANONICAL = "not_canonical"


_SCHEMA_REASONS = frozenset(
    {
        RefusalReason.TOO_LARGE,
        RefusalReason.NOT_UTF8,
        RefusalReason.YAML_SYNTAX,
        RefusalReason.YAML_ANCHOR,
        RefusalReason.YAML_ALIAS,
        RefusalReason.YAML_TAG,
        RefusalReason.YAML_MERGE_KEY,
        RefusalReason.MULTIPLE_DOCUMENTS,
        RefusalReason.NOT_A_MAPPING,
        RefusalReason.DUPLICATE_KEY,
        RefusalReason.KEY_NOT_STRING,
        RefusalReason.NON_ASCII_KEY,
        RefusalReason.AMBIGUOUS_SCALAR,
        RefusalReason.NUMBER_TOO_LARGE,
        RefusalReason.CONTROL_CHARACTER,
        RefusalReason.TOO_DEEP,
        RefusalReason.UNKNOWN_KEY,
        RefusalReason.MISSING_KEY,
        RefusalReason.WRONG_TYPE,
        RefusalReason.INVALID_VALUE,
        RefusalReason.INVALID_KEY,
        RefusalReason.FILE_NOT_ALLOWED,
        RefusalReason.FILE_MISSING,
        RefusalReason.FOLDER_TOO_LARGE,
        RefusalReason.ID_MISMATCH,
        RefusalReason.SCRIPT_MISSING,
        RefusalReason.SCRIPT_TEST_MISSING,
    }
)
_KIND_GUARDRAILS = frozenset({Guardrail.CG10, Guardrail.CG19})

_PATH = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+|\[[0-9]{1,4}\])*$")
_UNSAFE = re.compile(r"[^A-Za-z0-9_.-]")


def schema_path(*parts: str | int) -> str:
    """A ``SchemaPath`` from document keys and list indices: ``requests.alerts.path``,
    ``connector.actions.endpoint.isolate.uses[1]``. A character outside
    ``[A-Za-z0-9_.-]`` becomes ``_``; a dotted key (an action id) gives two segments."""
    segments: list[str] = []
    for part in parts:
        if isinstance(part, int):
            index = f"[{min(max(part, 0), 9999)}]"
            if segments:
                segments[-1] += index
            else:
                segments.append(f"item{index}")
            continue
        segments.extend(segment or "_" for segment in _UNSAFE.sub("_", part).split("."))
    path = ".".join(segments) or ROOT_PATH
    while len(path) > MAX_PATH_LENGTH and "." in path:
        path = path.rsplit(".", 1)[0]
    return path if _PATH.match(path) and len(path) <= MAX_PATH_LENGTH else ROOT_PATH


@dataclass(frozen=True, slots=True)
class Refusal:
    """One refusal: a schema path, a reason code and the guardrail, never a value."""

    path: str
    reason: RefusalReason
    guardrail: Guardrail | None = None

    @property
    def check(self) -> ConnectorCheckKind:
        """The validation step this refusal fails (``connector_checks.kind``)."""
        if self.guardrail in _KIND_GUARDRAILS:
            return ConnectorCheckKind.KINDS
        if self.guardrail is not None:
            return ConnectorCheckKind.GUARDRAILS
        if self.reason in _SCHEMA_REASONS:
            return ConnectorCheckKind.SCHEMA
        return ConnectorCheckKind.COMPILE

    def failure(self) -> ConnectorFailure:
        return ConnectorFailure(
            path=self.path,
            reason=self.reason.value,
            guardrail=self.guardrail.value if self.guardrail else None,
        )

    def __str__(self) -> str:
        suffix = f" ({self.guardrail.value})" if self.guardrail else ""
        return f"{self.path}: {self.reason.value}{suffix}"


class DefinitionRefusedError(ValueError):
    """A definition was refused. Carries every refusal found; the message names paths,
    reason codes and guardrails, never a value."""

    def __init__(self, refusals: Sequence[Refusal]) -> None:
        self.refusals: tuple[Refusal, ...] = tuple(refusals)
        shown = "; ".join(str(r) for r in self.refusals[:MAX_MESSAGE_REFUSALS])
        more = len(self.refusals) - MAX_MESSAGE_REFUSALS
        tail = f"; and {more} more" if more > 0 else ""
        super().__init__(f"connector definition refused: {shown}{tail}")

    def reasons(self) -> set[tuple[str, RefusalReason]]:
        """``(path, reason)`` of every refusal, for tests and reports."""
        return {(r.path, r.reason) for r in self.refusals}

    def failures(self) -> list[ConnectorFailure]:
        return [r.failure() for r in self.refusals]


class Refusals:
    """Collects refusals while a definition is checked; ``raise_if_any`` ends a stage."""

    def __init__(self) -> None:
        self._found: list[Refusal] = []

    def add(self, path: str, reason: RefusalReason, guardrail: Guardrail | None = None) -> None:
        refusal = Refusal(path, reason, guardrail)
        if refusal not in self._found:
            self._found.append(refusal)

    def extend(self, refusals: Iterable[Refusal]) -> None:
        for refusal in refusals:
            self.add(refusal.path, refusal.reason, refusal.guardrail)

    def __bool__(self) -> bool:
        return bool(self._found)

    def __len__(self) -> int:
        return len(self._found)

    def items(self) -> tuple[Refusal, ...]:
        return tuple(self._found)

    def raise_if_any(self) -> None:
        if self._found:
            raise DefinitionRefusedError(self._found)
