"""The content items of a version as the lint reads them, and the run of the engine.

A :class:`LintInput` is one file of a version with what its checks need from beside it: a
notebook with its scenarios, a legacy flow's notebook with its scenarios and its detection
rule files, a detection rule file with its tests, an action script. Its
:attr:`~LintInput.sha256` is the hash a finding and a waiver bind to: the file's own SHA-256
when it has no context, else the SHA-256 of the file's hash and the hashes of the context
files in order. A change of the file or of what its checks read is a new hash: it drops
every waiver of the old one.

Ruff's warnings (KL-20) are added only where the pinned ruff exists beside the interpreter
(``knots.lint.cli.pinned_ruff``); a missing or failing ruff is never a finding and never
blocks (its findings are warnings).
"""

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from knots.lint import (
    Content,
    ContentKind,
    Finding,
    LintContext,
    RuleSet,
    YamlRefusedError,
    detection_rule_content,
    lint,
    notebook_bytes_content,
    parse_yaml,
    script_bytes_content,
    with_context,
    yaml_documents,
)
from knots.lint.cli import UsageError, pinned_ruff, ruff_of

from vibesoar_contracts.lint import LintContentKind

ENGINE_KINDS: dict[LintContentKind, ContentKind] = {
    LintContentKind.NOTEBOOK: ContentKind.NOTEBOOK,
    LintContentKind.LEGACY_FLOW: ContentKind.LEGACY_FLOW,
    LintContentKind.ACTION_SCRIPT: ContentKind.ACTION_SCRIPT,
    LintContentKind.DETECTION_RULE: ContentKind.DETECTION_RULE,
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class LintInput:
    """One content item of a version: its kind, its path in the content repository, its
    bytes and the context files its checks read (``None``: not known, those rules are not
    evaluated)."""

    kind: LintContentKind
    path: str
    data: bytes
    stem: str | None = None
    scenarios: tuple[bytes, ...] | None = None
    rule_files: tuple[bytes, ...] | None = None

    @property
    def sha256(self) -> str:
        own = sha256(self.data)
        if self.scenarios is None and self.rule_files is None:
            return own
        parts = [f"knots-lint-input-1\n{self.kind.value}\n{own}"]
        if self.scenarios is not None:
            parts.append("scenarios:" + ",".join(sha256(s) for s in self.scenarios))
        if self.rule_files is not None:
            parts.append("rules:" + ",".join(sha256(r) for r in self.rule_files))
        return sha256("\n".join(parts).encode())

    def context(self) -> LintContext:
        return LintContext(
            scenarios=None if self.scenarios is None else yaml_documents(self.scenarios),
            rule_files=None if self.rule_files is None else yaml_documents(self.rule_files),
        )


def content_of(item: LintInput) -> Content:
    context = item.context()
    kind = ENGINE_KINDS[item.kind]
    if kind is ContentKind.ACTION_SCRIPT:
        return with_context(script_bytes_content(item.data), context)
    if kind is ContentKind.DETECTION_RULE:
        try:
            document = parse_yaml(item.data)
        except YamlRefusedError:
            return Content(kind, unreadable="the YAML could not be read", context=context)
        return detection_rule_content(document, context, source=item.data.decode("utf-8"))
    return with_context(notebook_bytes_content(item.data, item.stem), context)


def ruff_binary() -> Path | None:
    """The pinned ruff beside this interpreter, or ``None`` where it is not (the API's
    image): then KL-20 is not run."""
    try:
        return pinned_ruff()
    except (UsageError, OSError):
        return None


def run(
    item: LintInput, extra: RuleSet | None, ruff: Path | None = None
) -> tuple[list[Finding], bool]:
    """The findings of one item, and whether ruff's warnings are among them. Pure but for
    ruff (a subprocess, run in a thread by the callers)."""
    content = content_of(item)
    found = lint(content, extra)
    if ruff is None:
        return found, False
    try:
        return found + ruff_of(content, ruff), True
    except (UsageError, OSError):
        return found, False


def notebook_inputs(
    path: str, data: bytes, stem: str, scenarios: Mapping[str, bytes]
) -> list[LintInput]:
    """A capability notebook, with the scenario files of ``scenarios/<stem>/`` (its tests)
    in file name order, as ``vs-lint check`` reads them."""
    found = tuple(scenarios[name] for name in sorted(scenarios) if name.endswith(".yaml"))
    return [LintInput(LintContentKind.NOTEBOOK, path, data, stem=stem, scenarios=found)]


__all__ = [
    "LintInput",
    "content_of",
    "notebook_inputs",
    "ruff_binary",
    "run",
    "sha256",
]
