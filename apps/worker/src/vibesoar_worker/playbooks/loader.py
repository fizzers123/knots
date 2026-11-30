"""Load YAML playbooks into ``PlaybookDefinition`` (validated by Pydantic).

YAML is parsed with the safe loader only. Anchors and aliases are refused (no "billion
laughs"), duplicate keys are refused instead of silently keeping the last one, and a
file may hold at most ``MAX_BYTES``. A playbook whose declared configuration bounds exceed
a ceiling in code (a ``<name>Limit`` above the action kind's blast-radius ceiling, CG10) is
refused (``playbook_bounds_above_ceiling``, FT-031).

Every playbook it loads is also linted (AN-073, ``knots.lint``, rules KL-21 to KL-26), with
the facts of the action kinds (``vibesoar_connector_sdk.kinds``: risk floor, dry run).
The lint never refuses a load: the loader refuses exactly what ``PlaybookDefinition``
refuses, and a refusal names the lint rule and its fix where one says the same (KL-23).
The findings are kept on the library (``PlaybookLibrary.findings``) for the promotion.
"""

import json
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Final

import yaml
from knots._json import Json
from knots.lint import ActionFacts, Finding, LintContext, lint, playbook_content
from pydantic import JsonValue, TypeAdapter, ValidationError

from vibesoar_connector_sdk import ActionCatalog
from vibesoar_connector_sdk.kinds import ACTION_KINDS
from vibesoar_contracts.playbooks import ActionStep, PlaybookDefinition, walk_steps
from vibesoar_worker.playbooks.configuration import bounds_above_ceiling

MAX_BYTES = 256 * 1024
LIBRARY_PACKAGE = "vibesoar_worker.playbooks.library"

_JSON_OBJECT: TypeAdapter[dict[str, JsonValue]] = TypeAdapter(dict[str, JsonValue])


class PlaybookLoadError(ValueError):
    """The file is not a valid playbook. The message names the problem, not the content."""


class _StrictLoader(yaml.SafeLoader):
    pass


def _no_duplicates(loader: _StrictLoader, node: yaml.MappingNode) -> dict[object, object]:
    keys: set[object] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node)
        if key in keys:
            msg = f"duplicate key {key!s} on line {key_node.start_mark.line + 1}"
            raise PlaybookLoadError(msg)
        keys.add(key)
    return loader.construct_mapping(node)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


def parse_yaml(text: str) -> dict[str, JsonValue]:
    if len(text.encode("utf-8")) > MAX_BYTES:
        msg = f"playbook larger than {MAX_BYTES} bytes"
        raise PlaybookLoadError(msg)
    try:
        for event in yaml.parse(text, Loader=_StrictLoader):
            if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
                msg = "YAML anchors and aliases are not allowed in playbooks"
                raise PlaybookLoadError(msg)
        data: object = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - strict safe loader
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        where = f" on line {mark.line + 1}" if mark is not None else ""
        msg = f"not valid YAML{where}"
        raise PlaybookLoadError(msg) from None
    try:
        return _JSON_OBJECT.validate_python(data)
    except ValidationError:
        msg = "a playbook must be a YAML mapping of JSON values"
        raise PlaybookLoadError(msg) from None


ACTION_FACTS: Final[Mapping[str, ActionFacts]] = {
    kind.id: ActionFacts(kind.risk_floor.value, destructive=bool(kind.dry_run_modes))
    for kind in ACTION_KINDS.values()
}
"""What the playbook lint knows of each action: its kind's risk floor (a connector may
only raise it) and whether it is destructive (it has a dry run)."""


@dataclass(frozen=True)
class LoadedPlaybook:
    definition: PlaybookDefinition
    findings: tuple[Finding, ...]


def lint_playbook(
    raw: Mapping[str, JsonValue],
    suite: tuple[Json, ...] | None = None,
    source: str | None = None,
) -> list[Finding]:
    """The lint findings of a parsed playbook; ``suite`` is the response suite's files
    (``config/response/tests/*.yaml``), without which KL-26 is not evaluated, and
    ``source`` the YAML text, without which KL-33 (its comments) is not (AN-082)."""
    document: Json = json.loads(json.dumps(raw))
    context = LintContext(actions=ACTION_FACTS, scenarios=suite)
    return lint(playbook_content(document, context, source))


def _refusal(details: str, findings: list[Finding]) -> PlaybookLoadError:
    """The validator's refusal, with the rule and fix of a lint rule that says the same
    (a rule that is not waivable: only those mirror a refusal)."""
    fixes = "".join(f"; {f.rule_id}: {f.fix}" for f in findings if not f.waivable)
    return PlaybookLoadError(f"invalid playbook: {details}{fixes}")


def read_playbook(text: str) -> LoadedPlaybook:
    """The definition and its lint findings. Refuses what ``load_playbook`` refuses."""
    raw = parse_yaml(text)
    try:
        definition = PlaybookDefinition.model_validate(raw)
    except ValidationError as error:
        details = "; ".join(
            f"{'.'.join(str(p) for p in item['loc']) or '<root>'}: {item['msg']}"
            for item in error.errors(include_input=False, include_url=False)
        )
        raise _refusal(details, lint_playbook(raw, source=text)) from None
    above = bounds_above_ceiling(definition)
    if above is not None:
        raise PlaybookLoadError(f"invalid playbook: {above}")
    return LoadedPlaybook(definition, tuple(lint_playbook(raw, source=text)))


def load_playbook(text: str) -> PlaybookDefinition:
    return read_playbook(text).definition


def unknown_actions(definition: PlaybookDefinition, catalog: ActionCatalog) -> list[str]:
    """Action ids the playbook uses that no registered connector offers."""
    return sorted(
        {
            step.action_id
            for step, _ in walk_steps(definition.steps)
            if isinstance(step, ActionStep) and step.action_id not in catalog
        }
    )


class PlaybookLibrary:
    """Playbooks by id. One version per id: a run started on another version cannot resume."""

    def __init__(self, definitions: Iterable[PlaybookDefinition | LoadedPlaybook] = ()) -> None:
        self._by_id: dict[str, PlaybookDefinition] = {}
        self._findings: dict[str, tuple[Finding, ...]] = {}
        for definition in definitions:
            self.add(definition)

    def add(self, definition: PlaybookDefinition | LoadedPlaybook) -> None:
        """A definition built in code has no file to lint, so no findings."""
        loaded = definition if isinstance(definition, LoadedPlaybook) else None
        playbook = definition.definition if isinstance(definition, LoadedPlaybook) else definition
        if playbook.id in self._by_id:
            msg = f"playbook {playbook.id!r} is defined twice"
            raise PlaybookLoadError(msg)
        self._by_id[playbook.id] = playbook
        self._findings[playbook.id] = () if loaded is None else loaded.findings

    def findings(self, playbook_id: str) -> tuple[Finding, ...]:
        """The lint findings of a loaded playbook (AN-073); AN-071's gate reads them."""
        self.get(playbook_id)
        return self._findings[playbook_id]

    def get(self, playbook_id: str) -> PlaybookDefinition:
        try:
            return self._by_id[playbook_id]
        except KeyError:
            msg = f"unknown playbook {playbook_id!r}"
            raise LookupError(msg) from None

    def __iter__(self) -> Iterator[PlaybookDefinition]:
        return iter(sorted(self._by_id.values(), key=lambda d: d.id))

    def __contains__(self, playbook_id: object) -> bool:
        return playbook_id in self._by_id

    def check(self, catalog: ActionCatalog) -> dict[str, list[str]]:
        """Playbook id to the action ids missing from the catalog (empty when all is wired)."""
        missing = {d.id: unknown_actions(d, catalog) for d in self}
        return {k: v for k, v in missing.items() if v}

    @classmethod
    def from_directory(cls, path: Path) -> "PlaybookLibrary":
        return cls(
            read_playbook(file.read_text(encoding="utf-8")) for file in sorted(path.glob("*.yaml"))
        )

    @classmethod
    def builtin(cls) -> "PlaybookLibrary":
        """The sample playbooks shipped in ``playbooks/library``."""
        files = sorted(
            (f for f in resources.files(LIBRARY_PACKAGE).iterdir() if f.name.endswith(".yaml")),
            key=lambda f: f.name,
        )
        return cls(read_playbook(f.read_text(encoding="utf-8")) for f in files)
