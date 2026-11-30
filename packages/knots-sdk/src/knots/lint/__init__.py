"""The content lint (AN-070): one engine for notebooks, legacy flows, connector action
scripts, and (AN-073) playbook and detection rule YAML, rules with ids, and messages that
say what to write instead.

Pure: no I/O, standard library only, so it runs in the sandbox, at sync and in the
editor alike (only :mod:`knots.lint.cli` reads and writes files). The YAML front end,
:mod:`knots.lint._yaml`, is the one module that imports a YAML parser, and this package
never imports it at import time, so the sandbox does not load one. A finding names its
rule (``KL-<n>``, a bank's ``BL-<n>``), its severity, where it is, what is wrong, what to
write instead and the path of a good example; it never quotes a value of the content.
The catalog of every rule is ``docs/lint-rules.md`` (``uv run vs-lint catalog``)."""

from collections.abc import Iterable
from dataclasses import replace
from typing import Final

from knots._json import Json
from knots.lint._content import (
    MAX_SCRIPT_BYTES,
    notebook_bytes_content,
    notebook_content,
    script_bytes_content,
    script_content,
)
from knots.lint._detection import MIRROR
from knots.lint._documents import MAX_YAML_BYTES, YamlRefusedError
from knots.lint._model import (
    BANK_RULE_ID,
    YAML_KINDS,
    ActionFacts,
    Check,
    Content,
    ContentKind,
    DesignedRule,
    Finding,
    Hit,
    LintContext,
    LintError,
    Location,
    PythonUnit,
    Rule,
    RuleSet,
    Sample,
    Severity,
    YamlComment,
    bank_rules,
)
from knots.lint._rules import KNOTS_RULES
from knots.notebook import Notebook

__all__ = [
    "FLOW_RULES_MIRROR",
    "KNOTS_RULES",
    "MAX_SCRIPT_BYTES",
    "MAX_YAML_BYTES",
    "ActionFacts",
    "Check",
    "Content",
    "ContentKind",
    "DesignedRule",
    "Finding",
    "Hit",
    "LintContext",
    "LintError",
    "Location",
    "PythonUnit",
    "Rule",
    "RuleSet",
    "Sample",
    "Severity",
    "YamlComment",
    "YamlRefusedError",
    "bank_rules",
    "blocking",
    "detection_rule_content",
    "lint",
    "lint_notebook",
    "lint_notebook_bytes",
    "lint_sample",
    "lint_script",
    "lint_script_bytes",
    "notebook_bytes_content",
    "notebook_content",
    "parse_yaml",
    "playbook_content",
    "sample_content",
    "script_bytes_content",
    "script_content",
    "with_context",
    "yaml_documents",
]

FLOW_RULES_MIRROR: Final = MIRROR
"""The rule id of a detection flow folder whose parameters cell and ``rules/*.yaml``
differ (``vibesoar_worker.detection.flow_rules --check``)."""


def lint(content: Content, extra: RuleSet | None = None) -> list[Finding]:
    """The findings of the KNOTS rules, then of ``extra`` (a bank's rules, which only
    add)."""
    found = KNOTS_RULES.run(content)
    if extra is not None:
        if not all(BANK_RULE_ID.fullmatch(rule.id) for rule in extra.rules):
            msg = "a bank rule has an id BL-<n>; it cannot add to or replace a KNOTS rule"
            raise LintError(msg)
        found.extend(extra.run(content))
    return found


def lint_notebook(
    notebook: Notebook, stem: str | None = None, extra: RuleSet | None = None
) -> list[Finding]:
    """``stem`` is the file name without ``.ipynb``, for the kind's prefix."""
    return lint(notebook_content(notebook, stem), extra)


def lint_notebook_bytes(
    data: bytes, stem: str | None = None, extra: RuleSet | None = None
) -> list[Finding]:
    return lint(notebook_bytes_content(data, stem), extra)


def lint_script(text: str, extra: RuleSet | None = None) -> list[Finding]:
    return lint(script_content(text), extra)


def lint_script_bytes(data: bytes, extra: RuleSet | None = None) -> list[Finding]:
    return lint(script_bytes_content(data), extra)


def parse_yaml(data: bytes) -> Json:
    """A YAML document with the playbook loader's strict loading, or
    :class:`YamlRefusedError`. The parser is loaded here and not at import, so the sandbox
    never loads one."""
    from knots.lint import _yaml

    return _yaml.parse(data)


def yaml_documents(files: Iterable[bytes]) -> tuple[Json, ...]:
    """Scenario or rule files as a :class:`LintContext` takes them; a file that cannot be
    read is left out."""
    from knots.lint import _yaml

    return _yaml.documents(files)


def with_context(content: Content, context: LintContext) -> Content:
    """The content with what its checks need from beside the file."""
    return replace(content, context=context)


def playbook_content(
    document: Json, context: LintContext | None = None, source: str | None = None
) -> Content:
    """A parsed playbook (the loader's YAML, already read as JSON). ``source`` is the
    YAML text it was parsed from: without it the comment rule (KL-33) is not evaluated,
    because the parser drops comments."""
    return _document(ContentKind.PLAYBOOK, document, context, source)


def detection_rule_content(
    document: Json, context: LintContext | None = None, source: str | None = None
) -> Content:
    """A parsed detection rule file; ``source`` as for :func:`playbook_content`."""
    return _document(ContentKind.DETECTION_RULE, document, context, source)


def _document(
    kind: ContentKind, document: Json, context: LintContext | None, source: str | None
) -> Content:
    ctx = LintContext() if context is None else context
    if not isinstance(document, dict):
        return Content(kind, unreadable="the YAML is not a mapping", context=ctx)
    content = Content(kind, document=document, context=ctx)
    if source is None:
        return content
    from knots.lint import _yaml

    return _yaml.with_comments(content, source)


def sample_content(sample: Sample) -> Content:
    """A rule's example, read as the content it stands for. The YAML front end is loaded
    here and not at import: only the rule tests and the catalog read YAML samples."""
    from knots.lint import _yaml

    context = _yaml.sample_context(sample)
    if sample.kind in YAML_KINDS:
        return _yaml.yaml_content(sample.kind, sample.data(), context)
    if sample.kind is ContentKind.ACTION_SCRIPT:
        return with_context(script_bytes_content(sample.data()), context)
    return with_context(notebook_bytes_content(sample.data(), sample.stem), context)


def lint_sample(sample: Sample, extra: RuleSet | None = None) -> list[Finding]:
    return lint(sample_content(sample), extra)


def blocking(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.severity is Severity.BLOCKING]
