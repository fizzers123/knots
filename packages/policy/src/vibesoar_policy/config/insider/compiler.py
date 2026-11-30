"""The compiler: ``insider`` documents → ``CompiledInsider`` (AN-021), as the other domains'.

:func:`compile_insider` reads the documents of one version (``{"guardrails": <bytes>}``) in
this order of checks:

1. at most 256 KiB in all (before anything is parsed);
2. exactly the document ``guardrails`` (another name: ``unknown_document``; none:
   ``missing_document``);
3. the safe YAML reader of the pipeline (no anchors, aliases, tags, directives, duplicate
   keys; no YAML 1.1 dates or sexagesimals);
4. no ``config.*`` key anywhere (G17);
5. the strict schema (``schema.GuardrailsDocument``), every error with its path (G1);
6. the schema version;
7. the compiled value, then every guardrail (IRG1, IRG6, IRG8, INS1 to INS3) on it.

It returns a :class:`CompiledInsider` or raises ``ConfigRefusedError`` with **every**
refusal of the step that failed. :func:`load_compiled` is the loader's side (G16).

The shipped baseline (``baseline/guardrails.yaml``) is version 1. No behaviour existed
before the domain (no insider case could be opened before ADR 0029), so nothing an
installation could have set holds it; ``config/insider/guardrails.yaml`` is a
byte-identical copy and the golden snapshot ``tests/golden/insider-2026-11.snapshot`` of
``packages/policy`` records its compiled value.
"""

from collections.abc import Mapping
from functools import cache
from importlib import resources

from vibesoar_contracts.config import MAX_DOCUMENT_BYTES
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.insider.compiled import CompiledInsider, CompiledInsiderSnapshot
from vibesoar_policy.config.insider.guardrails import check_compiled
from vibesoar_policy.config.insider.schema import GuardrailsDocument
from vibesoar_policy.config.insider.vocabulary import DOCUMENT, DOMAIN, SCHEMA_VERSION
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail, Refusal, RefusalReason
from vibesoar_policy.config.schema import validate
from vibesoar_policy.config.yaml_safe import read_yaml

R = RefusalReason
BASELINE_PACKAGE = "vibesoar_policy.config.insider"
BASELINE_FOLDER = "baseline"


def _parse(raw: bytes, refusals: list[Refusal]) -> GuardrailsDocument | None:
    try:
        data = read_yaml(DOCUMENT, raw)
    except ConfigRefusedError as error:
        refusals.extend(error.refusals)
        return None
    try:
        data, pipeline = pipeline_key_refusals(DOCUMENT, data)
        parsed = validate(GuardrailsDocument, DOCUMENT, data)
    except RecursionError:
        refusals.append(Refusal(DOCUMENT, R.TOO_LARGE))
        return None
    refusals.extend(pipeline)
    if isinstance(parsed, list):
        refusals.extend(parsed)
        return None
    return parsed


def compile_insider(files: Mapping[str, bytes]) -> CompiledInsider:
    """Compile the documents of one ``insider`` version."""
    if sum(len(data) for data in files.values()) > MAX_DOCUMENT_BYTES:
        raise ConfigRefusedError([Refusal(DOMAIN, R.TOO_LARGE)])
    refusals = [Refusal(DOMAIN, R.UNKNOWN_DOCUMENT) for name in files if name != DOCUMENT]
    if DOCUMENT not in files:
        refusals.append(Refusal(DOCUMENT, R.MISSING_DOCUMENT))
    if refusals:
        raise ConfigRefusedError(refusals)
    parsed = _parse(files[DOCUMENT], refusals)
    if refusals or parsed is None:
        raise ConfigRefusedError(refusals or [Refusal(DOCUMENT, R.INVALID_VALUE, Guardrail.G1)])
    if parsed.schema_version != SCHEMA_VERSION:
        raise ConfigRefusedError(
            [Refusal(f"{DOCUMENT}.schemaVersion", R.SCHEMA_VERSION, Guardrail.G1)]
        )
    compiled = CompiledInsider(parsed)
    found = check_compiled(compiled)
    if found:
        raise ConfigRefusedError(found)
    return compiled


def load_compiled(text: str | bytes) -> CompiledInsider:
    """A stored compiled value, validated and checked by every guardrail again (G16)."""
    try:
        compiled = CompiledInsider.from_snapshot(
            CompiledInsiderSnapshot.model_validate_json(text, strict=True)
        )
    except (ValueError, TypeError):
        raise ConfigRefusedError([Refusal("compiled", R.NOT_ROUND_TRIP, Guardrail.G16)]) from None
    found = check_compiled(compiled)
    if found:
        raise ConfigRefusedError(found)
    return compiled


def baseline_documents() -> dict[str, bytes]:
    """The shipped baseline documents, ``baseline/<name>.yaml``."""
    folder = resources.files(BASELINE_PACKAGE).joinpath(BASELINE_FOLDER)
    return {
        f.name.removesuffix(".yaml"): f.read_bytes()
        for f in sorted(folder.iterdir(), key=lambda f: f.name)
        if f.name.endswith(".yaml")
    }


@cache
def compile_baseline() -> CompiledInsider:
    """The shipped baseline, compiled once per process."""
    return compile_insider(baseline_documents())
