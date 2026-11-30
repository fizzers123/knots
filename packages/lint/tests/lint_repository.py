import json
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

from vibesoar_lint.baseline import BASELINE_FILE, render_baseline
from vibesoar_lint.scope import SCOPE_FILE

ROOT: Final = Path(__file__).resolve().parents[3]
AUTHOR: Final = ("-c", "user.name=Lint Test", "-c", "user.email=lint-test@knots.example")


def git(root: Path, *args: str) -> str:
    finished = subprocess.run(  # noqa: S603 fixed git arguments in a scratch repository
        ["git", *AUTHOR, *args],  # noqa: S607 the git of PATH
        cwd=root,
        capture_output=True,
        check=True,
        text=True,
    )
    return finished.stdout


def scratch_repository(root: Path) -> Path:
    git(root, "init", "--quiet", "--initial-branch=main")
    (root / SCOPE_FILE).parent.mkdir(parents=True)
    shutil.copy(ROOT / SCOPE_FILE, root / SCOPE_FILE)
    return root


def write(root: Path, path: str, text: str) -> None:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def write_baseline(root: Path, counts: dict[str, int]) -> None:
    write(root, BASELINE_FILE, render_baseline(counts))


def commit(root: Path, title: str) -> str:
    git(root, "add", "--all")
    git(root, "commit", "--quiet", "--allow-empty", "-m", title)
    return git(root, "rev-parse", "HEAD").strip()


def baseline_counts(root: Path) -> dict[str, int]:
    files: dict[str, int] = json.loads((root / BASELINE_FILE).read_text(encoding="utf-8"))["files"]
    return files


def eslint_probe(cases: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    finished = subprocess.run(
        ["pnpm", "exec", "node", "packages/lint/tests/eslint_probe.mjs"],  # noqa: S607 pnpm of PATH
        cwd=ROOT,
        input=json.dumps(cases),
        capture_output=True,
        check=True,
        text=True,
    )
    answers: list[dict[str, object]] = json.loads(finished.stdout)
    return answers


def eslint_forms() -> dict[str, object]:
    finished = subprocess.run(
        ["pnpm", "exec", "node", "packages/lint/tests/eslint_forms.mjs"],  # noqa: S607 pnpm of PATH
        cwd=ROOT,
        capture_output=True,
        check=True,
        text=True,
    )
    forms: dict[str, object] = json.loads(finished.stdout)
    return forms
