"""The compiler: ``compliance`` documents → ``CompiledCompliance`` (FT-050), as
``vibesoar_policy.config.sla.compiler`` for SLA.

:func:`compile_compliance` reads the documents of one version (``{"regime-finma": <bytes>,
...}``) in this order of checks:

1. at most 256 KiB in all (before anything is parsed);
2. every name is ``regime-<id>`` or ``framework-<id>``;
3. the safe YAML reader of the pipeline (no anchors, aliases, tags, directives, duplicate
   keys; no YAML 1.1 dates or sexagesimals: ``2026-12-25`` and ``12:00`` are strings that
   the schema reads);
4. no ``config.*`` key anywhere (G17);
5. the schema: today's document models (``RegimeDocument``, ``FrameworkDocument``, and the
   contract's ``ReportingRegime`` and ``ControlFramework`` inside them), validated as JSON
   in strict mode, camelCase keys only, unknown keys refused, every error with its path;
6. the compiled value, then every guardrail CMP1 to CMP5 on it.

It returns a :class:`CompiledCompliance` or raises ``ConfigRefusedError`` with **every**
refusal of the step that failed. :func:`load_compiled` is the loader's side (G16).

The shipped baseline is today's data directory (``vibesoar_compliance/data/``), byte for
byte: :func:`baseline_documents` names its files as documents, and
``compile_baseline().to_json()`` equals the golden snapshot and the value of
``load_catalog()`` (the file loader every request used before this domain).
"""

import json
import re
from collections.abc import Mapping
from functools import cache
from pathlib import Path

from pydantic import BaseModel, ValidationError
from pydantic_core import ErrorDetails

from vibesoar_compliance.catalog import (
    DEFAULT_DATA_DIR,
    FRAMEWORKS,
    REGIMES,
    SUFFIX,
    CatalogError,
    load_catalog,
)
from vibesoar_compliance.config.compiled import CompiledCompliance, CompiledComplianceSnapshot
from vibesoar_compliance.config.guardrails import check_compiled
from vibesoar_compliance.config.vocabulary import (
    DOMAIN,
    FRAMEWORK_PREFIX,
    MAX_FRAMEWORKS,
    MAX_REGIMES,
    REGIME_PREFIX,
    framework_document,
    regime_document,
)
from vibesoar_compliance.documents import FrameworkDocument, RegimeDocument
from vibesoar_contracts.config import MAX_DOCUMENT_BYTES
from vibesoar_contracts.ids import SLUG_PATTERN
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.refusals import (
    ConfigRefusedError,
    Guardrail,
    Refusal,
    RefusalReason,
    path_of,
)
from vibesoar_policy.config.yaml_safe import Plain, read_yaml

R = RefusalReason
_SLUG = re.compile(SLUG_PATTERN)
_DOCUMENT_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_REASONS: dict[str, RefusalReason] = {
    "extra_forbidden": R.UNKNOWN_KEY,
    "missing": R.MISSING_KEY,
    "enum": R.UNKNOWN_VALUE,
    "literal_error": R.UNKNOWN_VALUE,
    "string_pattern_mismatch": R.INVALID_VALUE,
    "too_long": R.TOO_MANY_VALUES,
    "too_short": R.INVALID_VALUE,
}
_TYPE_ERRORS = ("_type", "_parsing")


def _safe_name(name: str) -> str:
    return name if _DOCUMENT_NAME.match(name) else DOMAIN


def _kind(name: str) -> tuple[type[RegimeDocument] | type[FrameworkDocument], str] | None:
    """The model and the id of a document name, or ``None`` for an unknown name."""
    for prefix, model in ((REGIME_PREFIX, RegimeDocument), (FRAMEWORK_PREFIX, FrameworkDocument)):
        if name.startswith(prefix) and _SLUG.match(name.removeprefix(prefix)):
            return model, name.removeprefix(prefix)
    return None


def _size_refusals(files: Mapping[str, bytes]) -> list[Refusal]:
    total = 0
    for name in sorted(files):
        total += len(files[name])
        if total > MAX_DOCUMENT_BYTES:
            return [Refusal(_safe_name(name), R.TOO_LARGE)]
    return []


def _name_refusals(files: Mapping[str, bytes]) -> list[Refusal]:
    refusals = [Refusal(_safe_name(n), R.UNKNOWN_DOCUMENT) for n in files if _kind(n) is None]
    regimes = sum(1 for n in files if n.startswith(REGIME_PREFIX))
    frameworks = sum(1 for n in files if n.startswith(FRAMEWORK_PREFIX))
    if regimes > MAX_REGIMES:
        refusals.append(Refusal("regimes", R.TOO_MANY_VALUES))
    if frameworks > MAX_FRAMEWORKS:
        refusals.append(Refusal("frameworks", R.TOO_MANY_VALUES))
    return refusals


def _schema_refusal(document: str, error: ErrorDetails) -> Refusal:
    loc = [part for part in error["loc"] if isinstance(part, int) or "[" not in part]
    kind = error["type"]
    if loc == ["schemaVersion"] and kind != "missing":
        return Refusal(path_of(document, loc), R.SCHEMA_VERSION, Guardrail.G1)
    reason = _REASONS.get(kind)
    if reason is None:
        reason = (
            R.WRONG_TYPE
            if any(kind.endswith(suffix) for suffix in _TYPE_ERRORS)
            else R.INVALID_VALUE
        )
    return Refusal(path_of(document, loc), reason, Guardrail.G1)


def _python_name_keys(
    document: str, value: object, data: Plain, parts: list[str | int]
) -> list[Refusal]:
    """Keys spelt with a field's Python name (``ticket_types`` for ``ticketTypes``). The
    models accept both spellings for the file loader, so validation by alias alone would
    silently drop such a key where the field has a default (``extend_over_weekends``): a
    document must never say one thing in two spellings, or in one that is ignored (G1)."""
    found: list[Refusal] = []
    if isinstance(value, BaseModel) and isinstance(data, dict):
        for name, info in type(value).model_fields.items():
            alias = info.alias or name
            if alias != name and name in data:
                found.append(
                    Refusal(path_of(document, [*parts, name]), R.UNKNOWN_KEY, Guardrail.G1)
                )
            if alias in data:
                child: object = getattr(value, name)
                found += _python_name_keys(document, child, data[alias], [*parts, alias])
    elif isinstance(value, list | tuple) and isinstance(data, list):
        for index, (item, raw) in enumerate(zip(value, data, strict=False)):
            found += _python_name_keys(document, item, raw, [*parts, index])
    elif isinstance(value, dict) and isinstance(data, dict):
        for key, item in value.items():
            text = str(key)
            if text in data:
                found += _python_name_keys(document, item, data[text], [*parts, text])
    return found


def schema_validate[M: BaseModel](
    model: type[M], document: str, raw: bytes, refusals: list[Refusal]
) -> M | None:
    """``raw`` read safely (the pipeline's reader, G17's ``config.*`` keys refused) and
    validated as ``model``: JSON in strict mode, camelCase keys only (``by_name=False``: a
    snake_case key is unknown), every error with its schema path. The refusals are
    appended; ``None`` when there is one."""
    try:
        data = read_yaml(document, raw)
    except ConfigRefusedError as error:
        refusals.extend(error.refusals)
        return None
    try:
        data, pipeline = pipeline_key_refusals(document, data)
        refusals.extend(pipeline)
        parsed = model.model_validate_json(
            json.dumps(data), strict=True, by_alias=True, by_name=False
        )
    except ValidationError as error:
        refusals.extend(_schema_refusal(document, d) for d in error.errors(include_url=False))
        return None
    except RecursionError:
        refusals.append(Refusal(document, R.TOO_LARGE))
        return None
    spelt = _python_name_keys(document, parsed, data, [])
    if spelt:
        refusals.extend(spelt)
        return None
    return parsed


def compile_compliance(files: Mapping[str, bytes]) -> CompiledCompliance:
    """Compile the documents of one ``compliance`` version. A file of no known kind is
    refused by the name check before the documents are read."""
    refusals = _size_refusals(files)
    if refusals:
        raise ConfigRefusedError(refusals)
    refusals = _name_refusals(files)
    if refusals:
        raise ConfigRefusedError(refusals)
    regimes: dict[str, RegimeDocument] = {}
    frameworks: dict[str, FrameworkDocument] = {}
    for name in sorted(files):
        found = _kind(name)
        if found is None:
            continue
        model, key = found
        parsed = schema_validate(model, name, files[name], refusals)
        if isinstance(parsed, RegimeDocument):
            regimes[key] = parsed
        elif isinstance(parsed, FrameworkDocument):
            frameworks[key] = parsed
    if refusals:
        raise ConfigRefusedError(refusals)
    compiled = CompiledCompliance(regimes=regimes, frameworks=frameworks)
    found_refusals = check_compiled(compiled)
    if found_refusals:
        raise ConfigRefusedError(found_refusals)
    return compiled


def load_compiled(text: str | bytes) -> CompiledCompliance:
    """A stored compiled value, validated and checked by every guardrail again (G16)."""
    try:
        compiled = CompiledCompliance.from_snapshot(
            CompiledComplianceSnapshot.model_validate_json(text)
        )
    except ValueError:
        raise ConfigRefusedError([Refusal("compiled", R.NOT_ROUND_TRIP, Guardrail.G16)]) from None
    found = check_compiled(compiled)
    if found:
        raise ConfigRefusedError(found)
    return compiled


def directory_documents(directory: Path) -> dict[str, bytes]:
    """The files of a data directory (``regimes/<id>.yaml``, ``frameworks/<id>.yaml``,
    the layout of ``VIBESOAR_COMPLIANCE_DATA_DIR``) as documents of the domain, byte for
    byte: ``regime-<id>`` and ``framework-<id>``."""
    found: dict[str, bytes] = {}
    for sub, name in ((REGIMES, regime_document), (FRAMEWORKS, framework_document)):
        folder = directory / sub
        if not folder.is_dir():
            continue
        for path in sorted(folder.iterdir()):
            if path.is_file() and path.suffix == SUFFIX:
                found[name(path.stem)] = path.read_bytes()
    return found


def baseline_documents() -> dict[str, bytes]:
    """The shipped baseline documents: the package's data directory, byte for byte."""
    return directory_documents(DEFAULT_DATA_DIR)


@cache
def compile_baseline() -> CompiledCompliance:
    """The shipped baseline, compiled once per process: today's data."""
    return compile_compliance(baseline_documents())


def matches_baseline(directory: Path | None) -> bool:
    """Whether the data directory an installation configured
    (``VIBESOAR_COMPLIANCE_DATA_DIR``; ``None``: the shipped data) decides exactly what
    the shipped baseline decides. An unreadable or invalid directory never matches: its
    installation answered ``500`` for compliance until it was fixed, and the baseline must
    not quietly replace it."""
    if directory is None or directory.resolve() == DEFAULT_DATA_DIR.resolve():
        return True
    try:
        theirs = CompiledCompliance.from_catalog(load_catalog(directory))
    except CatalogError:
        return False
    return theirs.sha256() == compile_baseline().sha256()
