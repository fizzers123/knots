"""The compiler: ``response`` documents → ``CompiledResponse`` (FT-031), as the others'.

:func:`compile_response` reads the documents of a version (one per playbook, named by its
id) in this order of checks:

1. at most 256 KiB in all (before anything is parsed);
2. the safe YAML reader (no anchors, aliases, tags, directives, duplicate keys);
3. no ``config.*`` key anywhere (G17);
4. the strict schema, every error with its path;
5. the schema version of each document;
6. the compiled value, then every guardrail RSP1 to RSP3 on it.

It returns a :class:`CompiledResponse` or raises ``ConfigRefusedError`` with **every**
refusal of the step that failed. :func:`load_compiled` is the loader's side (G16).

The shipped baseline (``baseline/response/*.yaml``) is today's behaviour of every shipped
playbook: the values that reproduce the literals the files had before configuration
(``isolationType: Full``, ``expirationDays: 90``, ``purgeType: softDelete``), the catalog's
blast-radius limits, no extra gate (``approvalFromRisk: critical``, and no shipped step is
critical) and no excluded tiers. ``compile_baseline().to_json()`` equals the golden
snapshot ``packages/policy/tests/golden/response-2026-11.json``.
"""

import re
from collections.abc import Mapping
from functools import cache
from importlib import resources

from vibesoar_contracts.config import MAX_DOCUMENT_BYTES
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail, Refusal, RefusalReason
from vibesoar_policy.config.response.compiled import (
    CompiledResponse,
    CompiledResponseSnapshot,
    PlaybookValues,
)
from vibesoar_policy.config.response.guardrails import check_compiled
from vibesoar_policy.config.response.schema import PlaybookValuesDocument
from vibesoar_policy.config.response.vocabulary import (
    DOCUMENT_PATTERN,
    DOMAIN,
    MAX_PLAYBOOKS,
    SCHEMA_VERSION,
)
from vibesoar_policy.config.schema import validate
from vibesoar_policy.config.yaml_safe import read_yaml

R = RefusalReason
BASELINE_PACKAGE = "vibesoar_policy.config"
BASELINE_FOLDER = ("baseline", "response")
_DOCUMENT_NAME = re.compile(DOCUMENT_PATTERN)


def _safe_name(name: str) -> str:
    return name if _DOCUMENT_NAME.match(name) else DOMAIN


def _size_refusals(files: Mapping[str, bytes]) -> list[Refusal]:
    total = 0
    for name in sorted(files):
        total += len(files[name])
        if total > MAX_DOCUMENT_BYTES:
            return [Refusal(_safe_name(name), R.TOO_LARGE)]
    return []


def _parse(document: str, raw: bytes, refusals: list[Refusal]) -> PlaybookValuesDocument | None:
    try:
        data = read_yaml(document, raw)
    except ConfigRefusedError as error:
        refusals.extend(error.refusals)
        return None
    try:
        data, pipeline = pipeline_key_refusals(document, data)
        parsed = validate(PlaybookValuesDocument, document, data)
    except RecursionError:
        refusals.append(Refusal(document, R.TOO_LARGE))
        return None
    refusals.extend(pipeline)
    if isinstance(parsed, list):
        refusals.extend(parsed)
        return None
    return parsed


def compile_response(files: Mapping[str, bytes]) -> CompiledResponse:
    """Compile the documents of one ``response`` version (``{"<playbook-id>": <bytes>}``)."""
    refusals = _size_refusals(files)
    if refusals:
        raise ConfigRefusedError(refusals)
    refusals += [
        Refusal(_safe_name(name), R.UNKNOWN_DOCUMENT)
        for name in files
        if not _DOCUMENT_NAME.match(name)
    ]
    if len(files) > MAX_PLAYBOOKS:
        refusals.append(Refusal(DOMAIN, R.TOO_MANY_VALUES))
    if refusals:
        raise ConfigRefusedError(refusals)
    documents: dict[str, PlaybookValuesDocument] = {}
    for name in sorted(files):
        parsed = _parse(name, files[name], refusals)
        if parsed is not None:
            documents[name] = parsed
    if refusals:
        raise ConfigRefusedError(refusals)
    wrong = [
        Refusal(f"{name}.schemaVersion", R.SCHEMA_VERSION, Guardrail.G1)
        for name, document in documents.items()
        if document.schema_version != SCHEMA_VERSION
    ]
    if wrong:
        raise ConfigRefusedError(wrong)
    compiled = CompiledResponse(
        {
            name: PlaybookValues.of(d.playbook_id, d.playbook_version, d.values)
            for name, d in documents.items()
        }
    )
    found = check_compiled(compiled)
    if found:
        raise ConfigRefusedError(found)
    return compiled


def load_compiled(text: str | bytes) -> CompiledResponse:
    """A stored compiled value, validated and checked by every guardrail again (G16)."""
    try:
        compiled = CompiledResponse.from_snapshot(
            CompiledResponseSnapshot.model_validate_json(text)
        )
    except (ValueError, TypeError):
        raise ConfigRefusedError([Refusal("compiled", R.NOT_ROUND_TRIP, Guardrail.G16)]) from None
    found = check_compiled(compiled)
    if found:
        raise ConfigRefusedError(found)
    return compiled


def baseline_documents() -> dict[str, bytes]:
    """The shipped baseline documents, ``baseline/response/<playbook-id>.yaml``."""
    folder = resources.files(BASELINE_PACKAGE).joinpath(*BASELINE_FOLDER)
    return {
        f.name.removesuffix(".yaml"): f.read_bytes()
        for f in sorted(folder.iterdir(), key=lambda f: f.name)
        if f.name.endswith(".yaml")
    }


@cache
def compile_baseline() -> CompiledResponse:
    """The shipped baseline, compiled once per process: today's literals."""
    return compile_response(baseline_documents())
