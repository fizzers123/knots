"""The merge queue works in any checkout: a scratch repository with no remote, no site file
and no ``.env`` (OS-004).

The dry run judges every queue line the way ``merge.sh`` would and changes nothing. A real
run without the database settings stops before any rebase, with the key's name, so the merge
check never skips the database tests quietly. The timing-test lists moved to ``common.sh``
and still match exactly the tests the two scripts matched before.
"""

import ast
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

KIT = Path(__file__).resolve().parents[1]
REPOSITORY = KIT.parents[1]
KIT_FILES = (
    "common.sh",
    "guard.sh",
    "merge.sh",
    "mergequeue.sh",
    "mergeseq.sh",
    "rebase_union.sh",
    "union_conflicts.py",
)
BASH = shutil.which("bash") or "/bin/bash"
GIT = shutil.which("git") or "/usr/bin/git"
GREP = shutil.which("grep") or "/usr/bin/grep"
QUEUE = Path("var/orchestration/merge-queue.txt")
OWNED = "^owned/"

MERGE_TIMING_BEFORE_OS004 = (
    r"(test_calls_latency\.py|test_seal_latency\.py|test_gold_latency\.py|test_bronze_latency\.py)::"
    r"|test_role_review\.py::test_a_black_holed_idp_never_blocks_other_sessions"
    r"|test_config_sweep\.py::test_the_sweep_passes_on_the_baseline_in_under_30_seconds"
)
"""``TIMING`` as ``merge.sh`` wrote it before OS-004 moved it to ``common.sh``."""

QUEUE_BENCH_BEFORE_OS004 = (
    "test_calls_latency.py::|test_seal_latency.py::|test_gold_latency.py::"
    "|test_bronze_latency.py::"
    "|test_role_review.py::test_a_black_holed_idp_never_blocks_other_sessions"
    "|test_config_sweep.py::test_the_sweep_passes_on_the_baseline_in_under_30_seconds"
    "|test_loader.py::test_two_processes_switch_within_ten_seconds_of_a_promotion"
)
"""``BENCH`` as ``mergequeue.sh`` wrote it before OS-004 moved it to ``common.sh``."""


@dataclass(frozen=True)
class Finished:
    code: int
    out: str


def scratch_environment(home: Path) -> dict[str, str]:
    kept = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "VIBESOAR_"))}
    return {
        **kept,
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": str(home / "gitconfig"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "KNOTS test",
        "GIT_AUTHOR_EMAIL": "test@knots.example",
        "GIT_COMMITTER_NAME": "KNOTS test",
        "GIT_COMMITTER_EMAIL": "test@knots.example",
    }


def run(command: list[str], cwd: Path, env: dict[str, str], stdin: str = "") -> Finished:
    finished = subprocess.run(  # noqa: S603 - git, grep or bash with the kit's fixed scripts
        command, cwd=cwd, env=env, input=stdin, capture_output=True, text=True, check=False
    )
    return Finished(finished.returncode, finished.stdout + finished.stderr)


@dataclass(frozen=True)
class Scratch:
    root: Path
    env: dict[str, str]

    def git(self, *args: str, cwd: Path | None = None) -> str:
        done = run([GIT, *args], cwd or self.root, self.env)
        assert done.code == 0, done.out
        return done.out.strip()

    def write(self, relative: str, text: str, cwd: Path | None = None) -> None:
        path = (cwd or self.root) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def commit(self, relative: str, text: str, cwd: Path | None = None) -> None:
        self.write(relative, text, cwd)
        self.git("add", relative, cwd=cwd)
        self.git("commit", "-q", "-m", f"change {relative}", cwd=cwd)

    def branch(self, name: str) -> Path:
        self.git("worktree", "add", "-q", f".worktrees/{name}", "-b", name, "main")
        return self.root / ".worktrees" / name

    def kit(self, script: str, *args: str) -> Finished:
        return run([BASH, f"scripts/orchestration/{script}", *args], self.root, self.env)

    def refs(self) -> str:
        return self.git("for-each-ref", "--format=%(refname) %(objectname)", "refs/heads")


def queue_line(branch: str, regex: str, title: str) -> str:
    return f"{branch}|{regex}|{title}\n"


@pytest.fixture
def scratch(tmp_path: Path) -> Scratch:
    home = tmp_path / "home"
    home.mkdir()
    (home / "gitconfig").write_text("", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    made = Scratch(repo, scratch_environment(home))
    made.git("init", "-q", "-b", "main")
    for name in KIT_FILES:
        target = repo / "scripts" / "orchestration" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(KIT / name, target)
    made.write(".gitignore", ".worktrees/\n/var/\n")
    made.write("owned/a.txt", "a\n")
    made.write("owned/c.txt", "c\n")
    made.write("shared.txt", "shared\n")
    made.git("add", ".")
    made.git("commit", "-q", "-m", "start")
    return made


@pytest.fixture
def queued(scratch: Scratch) -> Scratch:
    scratch.commit("owned/a.txt", "a, changed\n", cwd=scratch.branch("vs-t1-good"))
    scratch.commit("shared.txt", "shared, changed\n", cwd=scratch.branch("vs-t2-outside"))
    scratch.commit("owned/c.txt", "c, branch\n", cwd=scratch.branch("vs-t3-conflict"))
    dirty = scratch.branch("vs-t4-dirty")
    scratch.commit("owned/d.txt", "d\n", cwd=dirty)
    scratch.write("owned/untracked.txt", "left behind\n", cwd=dirty)
    scratch.commit("owned/c.txt", "c, main\n")
    scratch.write(
        str(QUEUE),
        queue_line("vs-t1-good", OWNED, "[T-1] A good branch")
        + queue_line("vs-t2-outside", OWNED, "[T-2] A file outside its owns")
        + queue_line("vs-t3-conflict", OWNED, "[T-3] A conflict with main")
        + queue_line("vs-t4-dirty", OWNED, "[T-4] A dirty worktree")
        + queue_line("vs-t5-missing", OWNED, "[T-5] No worktree")
        + queue_line("vs-t1-good", OWNED, "No issue id"),
    )
    return scratch


def test_the_dry_run_judges_every_line_and_changes_nothing(queued: Scratch) -> None:
    queue_before = (queued.root / QUEUE).read_bytes()
    refs_before = queued.refs()

    done = queued.kit("mergequeue.sh", "--dry-run")

    assert done.code == 1, done.out
    lines = done.out.splitlines()
    assert lines == [
        "vs-t1-good would merge onto main as: [T-1] A good branch",
        "vs-t2-outside would not merge: OUTSIDE OWNS: shared.txt ",
        "vs-t3-conflict would not merge: REAL CONFLICT: owned/c.txt ",
        "vs-t4-dirty would not merge: DIRTY worktree",
        "vs-t5-missing would not merge: no branch vs-t5-missing",
        "vs-t1-good would not merge: title 'No issue id' does not start with [<issue id>]",
        "dry run: 6 lines, 1 would merge, 5 would not",
    ]
    assert (queued.root / QUEUE).read_bytes() == queue_before
    assert queued.refs() == refs_before
    assert queued.git("log", "--format=%s", "-1", "main") == "change owned/c.txt"
    assert str(queued.root) not in done.out


def test_the_dry_run_needs_no_remote_no_site_file_and_no_env(queued: Scratch) -> None:
    (queued.root / QUEUE).write_text(queue_line("vs-t1-good", OWNED, "[T-1] A good branch"))

    done = queued.kit("mergequeue.sh", "--dry-run", str(QUEUE))

    assert done.code == 0, done.out
    assert done.out.splitlines()[-1] == "dry run: 1 lines, 1 would merge, 0 would not"
    assert queued.git("remote") == ""
    assert not (queued.root / "infra" / "site").exists()
    assert not (queued.root / ".env").exists()


def test_the_dry_run_keeps_both_sides_of_an_append_only_conflict(scratch: Scratch) -> None:
    definitions = "apps/worker/src/vibesoar_worker/canary/definitions.yaml"
    scratch.commit(definitions, "- first\n")
    scratch.commit(definitions, "- first\n- branch\n", cwd=scratch.branch("vs-t6-append"))
    scratch.commit(definitions, "- first\n- main\n")
    regex = r"^apps/worker/src/vibesoar_worker/canary/definitions\.yaml$"
    (scratch.root / QUEUE).parent.mkdir(parents=True)
    (scratch.root / QUEUE).write_text(queue_line("vs-t6-append", regex, "[T-6] Append"))

    done = scratch.kit("mergequeue.sh", "--dry-run")

    assert done.code == 0, done.out
    assert done.out.splitlines()[0] == "vs-t6-append would merge onto main as: [T-6] Append"


def test_a_real_run_without_env_stops_before_the_rebase(queued: Scratch) -> None:
    good = queue_line("vs-t1-good", OWNED, "[T-1] A good branch")
    (queued.root / QUEUE).write_text(good)
    refs_before = queued.refs()

    done = queued.kit("mergequeue.sh")

    assert done.code == 1
    assert done.out.splitlines() == [
        "vs-t1-good not merged on attempt 1; failures:",
        "",
        "queue stopped at vs-t1-good",
    ]
    merge_out = (queued.root / "var/orchestration/vs-t1-good-merge.out").read_text()
    assert "SETUP FAILED: no .env in the repository root" in merge_out
    assert "VIBESOAR_DATABASE_URL" in merge_out
    assert queued.refs() == refs_before
    assert (queued.root / QUEUE).read_text() == good


@pytest.mark.parametrize("env_file", ["OTHER=1\n", "VIBESOAR_DATABASE_URL=\n"])
def test_merge_without_a_database_url_names_the_key(queued: Scratch, env_file: str) -> None:
    queued.write(".env", env_file)
    refs_before = queued.refs()

    for script in ("merge.sh", "mergeseq.sh"):
        done = queued.kit(script, "vs-t1-good", OWNED, "[T-1] A good branch")

        assert done.code == 1
        assert "SETUP FAILED: VIBESOAR_DATABASE_URL is missing or empty in .env" in done.out
        assert queued.refs() == refs_before


def test_merge_refuses_a_main_checkout_on_another_branch(queued: Scratch) -> None:
    queued.write(".env", "VIBESOAR_DATABASE_URL=postgresql://scratch@127.0.0.1:1/none\n")
    queued.git("checkout", "-q", "-b", "elsewhere")
    refs_before = queued.refs()

    done = queued.kit("merge.sh", "vs-t1-good", OWNED, "[T-1] A good branch")

    assert done.code == 1
    assert "SETUP FAILED: the main checkout is on 'elsewhere', not on MERGE_BASE 'main'" in done.out
    assert queued.refs() == refs_before


def test_each_attempt_keeps_its_logs_beside_the_latest(queued: Scratch) -> None:
    """A rerun overwrites ``merge-<branch>.log``; attempt n stays as ``.<n>.log``. A log the
    attempt did not write (a check log of an earlier run) is not kept as this attempt's."""
    queued.write(".env", "VIBESOAR_DATABASE_URL=postgresql://scratch@127.0.0.1:1/none\n")
    logs = queued.root / "var/orchestration"
    queued.write("var/orchestration/worktree-check-vs-t1-good.log", "an earlier run\n")
    queued.git("checkout", "-q", "-b", "elsewhere")

    for _ in range(2):
        done = queued.kit("mergeseq.sh", "vs-t1-good", OWNED, "[T-1] A good branch")
        assert done.code == 0, done.out

    refused = "SETUP FAILED: the main checkout is on 'elsewhere', not on MERGE_BASE 'main'"
    first = (logs / "merge-vs-t1-good.1.log").read_text(encoding="utf-8")
    second = (logs / "merge-vs-t1-good.2.log").read_text(encoding="utf-8")
    assert refused in first
    assert refused in second
    assert (logs / "merge-vs-t1-good.log").read_text(encoding="utf-8") == second
    assert not (logs / "merge-vs-t1-good.3.log").exists()
    assert sorted(p.name for p in logs.glob("worktree-check-*")) == [
        "worktree-check-vs-t1-good.log"
    ]


def common_setting(name: str) -> str:
    done = run(
        [BASH, "-c", f'. scripts/orchestration/common.sh; printf %s "${name}"'],
        REPOSITORY,
        dict(os.environ),
    )
    assert done.code == 0, done.out
    return done.out


def matched(pattern: str, test_ids: list[str]) -> set[str]:
    done = run([GREP, "-E", pattern], REPOSITORY, dict(os.environ), "\n".join(test_ids) + "\n")
    assert done.code in (0, 1), done.out
    return set(done.out.splitlines())


def repository_test_ids() -> list[str]:
    listed = run([GIT, "ls-files", "*test_*.py"], REPOSITORY, dict(os.environ))
    test_ids: list[str] = []
    for relative in listed.out.split():
        tree = ast.parse((REPOSITORY / relative).read_text(encoding="utf-8"))
        names = [
            node.name
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
            and node.name.startswith("test")
        ]
        test_ids += [f"{relative}::{name}" for name in names]
        test_ids += [f"{relative}::{name}[case-1]" for name in names]
    return test_ids


def test_the_moved_timing_lists_match_exactly_the_tests_they_matched_before() -> None:
    test_ids = repository_test_ids()
    timing = common_setting("TIMING")
    queue_retry = common_setting("QUEUE_RETRY")

    timing_tests = matched(timing, test_ids)
    assert timing_tests == matched(MERGE_TIMING_BEFORE_OS004, test_ids)
    assert matched(queue_retry, test_ids) == matched(QUEUE_BENCH_BEFORE_OS004, test_ids)
    assert matched(queue_retry, test_ids) - timing_tests == {
        "apps/api/tests/config_runtime/test_loader.py::"
        "test_two_processes_switch_within_ten_seconds_of_a_promotion",
        "apps/api/tests/config_runtime/test_loader.py::"
        "test_two_processes_switch_within_ten_seconds_of_a_promotion[case-1]",
    }
    assert len(timing_tests) >= 8


def test_each_script_reads_the_lists_from_common_sh_only() -> None:
    merge = (KIT / "merge.sh").read_text(encoding="utf-8")
    queue = (KIT / "mergequeue.sh").read_text(encoding="utf-8")

    assert '. "$R/scripts/orchestration/common.sh"' in merge
    assert "TIMING=" not in merge
    assert "BENCH_FILES=" not in merge
    assert ". scripts/orchestration/common.sh" in queue
    assert "BENCH=$QUEUE_RETRY" in queue
    assert "_latency" not in queue


def test_the_guard_refuses_a_system_without_its_tools(tmp_path: Path) -> None:
    bare = tmp_path / "bin"
    bare.mkdir()

    done = run(
        [BASH, str(KIT / "guard.sh"), "true"],
        tmp_path,
        {"PATH": str(bare), "HOME": str(tmp_path)},
    )

    assert done.code == 2
    assert "guard: unsupported system: flock is not on PATH (the guard needs Linux)" in done.out
