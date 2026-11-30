"""The worked example of ``docs/vibe-coding.md`` matches the repository's real files (OS-004).

The example is AN-104. Its commit ids belong to the history the issue was merged in, so the
checks read the files, never the commits: a fresh history (OS-006) passes them too.
"""

import re
import shutil
import subprocess
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[3]
GUIDE = (REPOSITORY / "docs" / "vibe-coding.md").read_text(encoding="utf-8")
KIT = REPOSITORY / "scripts" / "orchestration"
GIT = shutil.which("git") or "/usr/bin/git"
AN104_FILES = (
    "apps/worker/src/vibesoar_worker/canary/README.md",
    "apps/worker/src/vibesoar_worker/canary/__init__.py",
    "apps/worker/src/vibesoar_worker/canary/runner.py",
    "apps/worker/src/vibesoar_worker/canary/service.py",
    "apps/worker/src/vibesoar_worker/canary/store.py",
    "apps/worker/src/vibesoar_worker/canary/tasks.py",
    "apps/worker/src/vibesoar_worker/config/needs.py",
    "apps/worker/tests/canary_runs/conftest.py",
    "apps/worker/tests/canary_runs/test_acceptance.py",
    "apps/worker/tests/canary_runs/test_canary.py",
    "apps/worker/tests/canary_runs/test_watch_jobs.py",
)
"""The files AN-104's merge changed, its contract commit's ``needs.py`` among them."""

OUTSIDE_AN104 = (
    "apps/worker/src/vibesoar_worker/config/loader.py",
    "apps/worker/tests/canary_runs_other/test_x.py",
    "apps/api/src/vibesoar_api/canary/runner.py",
    "uv.lock",
)


def tracked(pattern: str) -> Path:
    listed = subprocess.run(  # noqa: S603 - git lists the tracked files
        [GIT, "ls-files", pattern],
        cwd=REPOSITORY,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    assert len(listed) == 1, listed
    return REPOSITORY / listed[0]


def guide_queue_line() -> tuple[str, str, str]:
    lines = [line for line in GUIDE.splitlines() if line.startswith("vs-an104-canary-watch|")]
    assert len(lines) == 1
    branch, rest = lines[0].split("|", 1)
    regex, title = rest.rsplit("|", 1)
    return branch, regex, title


def test_the_queue_line_owns_exactly_the_files_an104_changed() -> None:
    branch, regex, title = guide_queue_line()

    assert branch == "vs-an104-canary-watch"
    assert title.startswith("[AN-104] ")
    for name in AN104_FILES:
        assert (REPOSITORY / name).is_file(), name
        assert re.search(regex, name), name
    for name in OUTSIDE_AN104:
        assert not re.search(regex, name), name


def test_the_backlog_entry_and_the_progress_row_are_quoted_as_they_stand() -> None:
    backlog = tracked("*ANALYST_BACKLOG.md").read_text(encoding="utf-8")
    progress = tracked("*ANALYST_PROGRESS.md").read_text(encoding="utf-8")
    _, _, title = guide_queue_line()
    heading = f"#### AN-104 {title.removeprefix('[AN-104] ')}"
    owns = "- **Owns:** the worker's `canary` module and its tests; other files as contract diffs."

    assert heading in backlog
    assert f"> {heading}" in GUIDE
    assert owns in backlog
    assert f"> {owns}" in GUIDE
    rows = [line for line in GUIDE.splitlines() if line.startswith("| AN-104 ")]
    assert len(rows) == 1
    assert rows[0] in progress.splitlines()


def test_the_contract_and_the_design_it_names_are_in_the_tree() -> None:
    needs = (REPOSITORY / "apps/worker/src/vibesoar_worker/config/needs.py").read_text()
    runner = (REPOSITORY / "apps/worker/src/vibesoar_worker/canary/runner.py").read_text()

    assert "`vibesoar.canary.advance`" in GUIDE
    assert '"vibesoar.canary.advance"' in needs
    assert "class CanaryRunner" in runner
    assert "def advance(" in runner or "async def advance(" in runner


def test_every_kit_file_the_guide_names_exists() -> None:
    named = set(re.findall(r"`(scripts/orchestration/[\w./-]+)`", GUIDE))

    assert {
        "scripts/orchestration/AGENT_BRIEF.md",
        "scripts/orchestration/briefs/rules.md",
        "scripts/orchestration/briefs/wave-common.md",
        "scripts/orchestration/briefs/issue.md",
        "scripts/orchestration/common.sh",
        "scripts/orchestration/guard.sh",
        "scripts/orchestration/mergequeue.sh",
        "scripts/orchestration/tests/test_merge_queue.py",
    } <= named
    for name in named:
        assert (REPOSITORY / name).exists(), name


def test_the_settings_table_gives_the_scripts_own_defaults() -> None:
    guard = (KIT / "guard.sh").read_text(encoding="utf-8")
    merge = (KIT / "merge.sh").read_text(encoding="utf-8")
    common = (KIT / "common.sh").read_text(encoding="utf-8")
    defaults = dict(
        re.findall(r"\$\{(GUARD_\w+|MERGE_\w+):-\"?([^}\"]+)\"?\}", guard + merge + common)
    )

    assert defaults["MERGE_BASE"] == "main"
    assert f"| `MERGE_TRAILER` | `{defaults['MERGE_TRAILER']}` |" in GUIDE
    starts = f"| {defaults['GUARD_START_MB']}, {defaults['GUARD_START_LOAD']} |"
    assert starts in GUIDE
    limits = ", ".join(
        defaults[name]
        for name in ("GUARD_PAUSE_MB", "GUARD_RESUME_MB", "GUARD_KILL_MB", "GUARD_MAX_PAUSE_S")
    )
    assert f"| {limits} |" in GUIDE


def test_the_templates_hold_no_absolute_path() -> None:
    for template in sorted((KIT / "briefs").glob("*.md")):
        text = template.read_text(encoding="utf-8")

        assert "<repo>" in text, template.name
        assert not re.search(r"(?<![\w<])/(home|Users|root)/", text), template.name
