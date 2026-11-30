"""The compiler: ``lint`` documents → ``CompiledLint`` (AN-074), as the other domains'.

:func:`compile_lint` reads the documents of one version (``{"rules": <bytes>}``) in this
order of checks:

1. at most 256 KiB in all (before anything is parsed);
2. exactly the document ``rules`` (another name: ``unknown_document``; none:
   ``missing_document``);
3. the safe YAML reader of the pipeline (no anchors, aliases, tags, directives, duplicate
   keys; no YAML 1.1 dates or sexagesimals);
4. no ``config.*`` key anywhere (G17);
5. the strict schema (``vibesoar_contracts.lint_rules.LintRulesDocument``), every error
   with its path (G1);
6. the schema version;
7. the compiled value, then the guardrails of every load (LNT1, LNT2, LNT3, LNT4, LNT6,
   LNT7), then the ones of a compile (LNT2's titles, LNT5's examples).

It returns a :class:`CompiledLint` or raises ``ConfigRefusedError`` with **every** refusal
of the step that failed. :func:`load_compiled` is the loader's side (G16).

The shipped baseline (``baseline/rules.yaml``) is version 1: five example rules, one per
kind, that the shipped content passes. No bank rule decided anything before the domain, so
nothing an installation could have set holds it; ``config/lint/rules.yaml`` is a
byte-identical copy.
"""

from collections.abc import Mapping
from dataclasses import replace
from functools import cache
from importlib import resources

from vibesoar_contracts.config import MAX_DOCUMENT_BYTES
from vibesoar_contracts.lint_rules import BankRuleKind, LintRulesDocument
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.lint.compiled import CompiledLint, CompiledLintSnapshot
from vibesoar_policy.config.lint.guardrails import check_compiled, check_examples
from vibesoar_policy.config.lint.vocabulary import DOCUMENT, DOMAIN, SCHEMA_VERSION
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail, Refusal, RefusalReason
from vibesoar_policy.config.schema import validate
from vibesoar_policy.config.yaml_safe import read_yaml

R = RefusalReason
BASELINE_PACKAGE = "vibesoar_policy.config.lint"
BASELINE_FOLDER = "baseline"


def _parse(raw: bytes, refusals: list[Refusal]) -> LintRulesDocument | None:
    try:
        data = read_yaml(DOCUMENT, raw)
    except ConfigRefusedError as error:
        refusals.extend(error.refusals)
        return None
    try:
        data, pipeline = pipeline_key_refusals(DOCUMENT, data)
        parsed = validate(LintRulesDocument, DOCUMENT, data)
    except RecursionError:
        refusals.append(Refusal(DOCUMENT, R.TOO_LARGE))
        return None
    refusals.extend(pipeline)
    if isinstance(parsed, list):
        refusals.extend(_untagged(r) for r in parsed)
        return None
    return parsed


_KIND_TAGS = tuple(f".{kind.value}" for kind in BankRuleKind)


def _untagged(refusal: Refusal) -> Refusal:
    """A rule's path without the union tag pydantic puts after its index
    (``rules[0].forbidden_import.modules`` is ``rules[0].modules``)."""
    path = refusal.path
    for tag in _KIND_TAGS:
        head, found, tail = path.partition(tag)
        if found and head.endswith("]") and (not tail or tail[0] in ".["):
            return replace(refusal, path=head + tail)
    return refusal


def compile_lint(files: Mapping[str, bytes]) -> CompiledLint:
    """Compile the documents of one ``lint`` version."""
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
    compiled = CompiledLint(parsed)
    found = check_compiled(compiled)
    if found:
        raise ConfigRefusedError(found)
    found = check_examples(compiled)
    if found:
        raise ConfigRefusedError(found)
    return compiled


def load_compiled(text: str | bytes) -> CompiledLint:
    """A stored compiled value, validated and checked by the load guardrails again (G16)."""
    try:
        compiled = CompiledLint.from_snapshot(
            CompiledLintSnapshot.model_validate_json(text, strict=True)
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
def compile_baseline() -> CompiledLint:
    """The shipped baseline, compiled once per process."""
    return compile_lint(baseline_documents())
