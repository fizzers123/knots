import subprocess
from pathlib import Path
from typing import Final

GIT: Final = "git"
PNPM: Final = "pnpm"


class ToolError(RuntimeError):
    pass


def run_tool(root: Path, program: str, *args: str) -> bytes:
    finished = subprocess.run(  # noqa: S603 fixed programs and arguments, never a shell
        [program, *args],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if finished.returncode != 0:
        raise ToolError(f"{program} {args[0] if args else ''} failed".strip())
    return finished.stdout


def git(root: Path, *args: str) -> bytes:
    return run_tool(root, GIT, *args)


def git_or_none(root: Path, *args: str) -> bytes | None:
    try:
        return git(root, *args)
    except ToolError:
        return None


def eslint_counts_output(root: Path, script: str) -> bytes:
    # EXTERNAL(pnpm): `pnpm exec` runs the node that package.json's devEngines pins, offline
    return run_tool(root, PNPM, "exec", "node", script)
