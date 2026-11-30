"""The rules of ``flows/simple-detection`` as files and as its parameters cell (SM-013).

A flow version is its notebook and its test (ADR 0011): the sandbox gives a flow no
other file. So the rules a version runs live in the notebook's parameters cell
(``rules``, one map per rule), and ``rules/*.yaml`` in the flow folder are the same rules
as Sigma-style YAML files, for reading and reviewing. Edit a file, then write the
parameters cell from the folder; the command formats the notebook with ruff itself::

    uv run python -m vibesoar_worker.detection.flow_rules flows/simple-detection

``check`` (``--check``) is the content lint's rule KL-30 (AN-073, ``knots.lint``), which
``uv run vs-lint check flows/simple-detection`` also runs: it fails when the cell and the
files differ. The files are read with the lint's strict YAML loading (no anchors, tags or
duplicate keys). The worker's tests run it for the shipped flow, and also compare both
with the packaged default rules.
"""

import argparse
import importlib.util
import json
import pprint
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from knots.lint import (
    FLOW_RULES_MIRROR,
    LintContext,
    YamlRefusedError,
    lint,
    notebook_bytes_content,
    parse_yaml,
    with_context,
)
from knots.notebook import PARAMETERS_TAG, Notebook

from vibesoar_contracts.base import JsonValue

NOTEBOOK: Final = "flow.ipynb"
RULES: Final = "rules"
FOOTER: Final = (
    "disabled_rules = []\n"
    "max_detections_per_item = 20\n"
    'cti_rule = {"enabled": False, "highFromConfidence": 80}\n'
)
"""The parameters after ``rules``. The notebook's markdown cell says what each one does:
a parameters cell has no comment (AN-082, KL-33)."""


class FlowRulesError(ValueError):
    """The flow folder's rules and its notebook do not fit together."""


def folder_rules(folder: Path) -> list[JsonValue]:
    """``rules/*.yaml`` of the flow folder, parsed, in file name order."""
    found: list[JsonValue] = []
    for path in sorted((folder / RULES).glob("*.yaml")):
        try:
            loaded = parse_yaml(path.read_bytes())
        except YamlRefusedError as error:
            msg = f"{path.name}: {error}"
            raise FlowRulesError(msg) from None
        value: JsonValue = json.loads(json.dumps(loaded))
        found.append(value)
    if not found:
        msg = f"no rules in {folder / RULES}"
        raise FlowRulesError(msg)
    return found


def notebook_rules(notebook: bytes) -> list[JsonValue]:
    """The ``rules`` parameter of the notebook."""
    defaults = Notebook.parse(notebook).parameter_defaults()
    rules = defaults.get("rules")
    if not isinstance(rules, list):
        msg = "the parameters cell has no rules list"
        raise FlowRulesError(msg)
    return rules


def parameters_source(rules: Sequence[JsonValue]) -> str:
    body = pprint.pformat(list(rules), indent=1, width=80, sort_dicts=False)
    return f"rules = {body}\n{FOOTER}"


def ruff_format(path: Path) -> None:
    """``ruff format`` on the notebook, with the configuration ruff finds above it (the
    repository's ``flows/ruff.toml``), so the written cell is what ``make lint`` accepts."""
    if importlib.util.find_spec("ruff") is None:
        msg = "ruff is not installed: run `make setup`"
        raise FlowRulesError(msg)
    command = [sys.executable, "-m", "ruff", "format", "--quiet", str(path)]
    done = subprocess.run(command, check=False, capture_output=True)  # noqa: S603 - fixed argv
    if done.returncode != 0:
        msg = "ruff could not format the notebook"
        raise FlowRulesError(msg)


def write(folder: Path) -> None:
    """Replace the notebook's parameters cell with the folder's rules, then format it."""
    path = folder / NOTEBOOK
    document = json.loads(path.read_text(encoding="utf-8"))
    cells = document.get("cells", [])
    cell = next((c for c in cells if PARAMETERS_TAG in c.get("metadata", {}).get("tags", [])), None)
    if cell is None:
        msg = "the notebook has no parameters cell"
        raise FlowRulesError(msg)
    cell["source"] = parameters_source(folder_rules(folder)).splitlines(keepends=True)
    path.write_text(json.dumps(document, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    ruff_format(path)


def check(folder: Path) -> None:
    """The lint's rule KL-30 on the folder: the parameters cell holds the files' rules."""
    notebook = (folder / NOTEBOOK).read_bytes()
    notebook_rules(notebook)
    files = tuple(folder_rules(folder))
    content = with_context(notebook_bytes_content(notebook), LintContext(rule_files=files))
    if any(finding.rule_id == FLOW_RULES_MIRROR for finding in lint(content)):
        msg = "the parameters cell and rules/*.yaml differ: write the cell from the files"
        raise FlowRulesError(msg)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m vibesoar_worker.detection.flow_rules",
        description="Write (or --check) the rules parameter of a detection flow.",
    )
    parser.add_argument("folder", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    folder = Path(args.folder)
    try:
        if args.check:
            check(folder)
        else:
            write(folder)
    except (FlowRulesError, YamlRefusedError, OSError) as error:
        sys.stderr.write(f"flow_rules: {error}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
