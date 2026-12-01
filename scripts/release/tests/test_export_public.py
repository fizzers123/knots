"""scripts/release/export-public.sh (OS-006) on a scratch repository.

The scratch repository plays the tooling checkout: it holds a copy of the script, a stand-in
guard that records where and how it ran, and a Makefile whose ``setup`` and ``check`` record
what they saw. The scan is OS-003's real VL-11 rule (``vs-repo-lint`` of this checkout's
environment) on a scratch site folder with fictional values, mode 600; a pass-through on PATH
records its arguments. Stand-ins on PATH: ``uv`` and ``pnpm`` answer the root probes (and
``uv run`` passes the scan through); ``git`` logs every subcommand before running the real
git, so the tests prove that the script never pushes, fetches or adds a remote. The planted
value test runs the real ``uv`` as well.

The ``--onto`` tests (OS-012) push a first export to a scratch bare repository that plays the
public one, then export again on top of it: the script fetches only from that local path, and
the test pushes the result without force.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "export-public.sh"
REAL_GIT = shutil.which("git") or "/usr/bin/git"
REAL_SCAN = Path(sys.executable).with_name("vs-repo-lint")
REAL_UV = shutil.which("uv")
AUTHOR_NAME = "KNOTS Export Test"
AUTHOR_EMAIL = "export-test@knots.example"
AUTHOR = f"{AUTHOR_NAME} <{AUTHOR_EMAIL}>"
LOCAL_IDENTITY = "Local Checkout Identity"
PLANTED_VALUE = "planted-site-host-q7x"
SITE_KEY = "KNOTS_SITE_GIT_HOST"
DENIED_WORD = "Fictional Former Employer AG"
DATABASE_URL = "postgresql://scratch:stand-in@127.0.0.1:5432/scratch"
REFUSED = 1
USAGE = 2
EXPORTED_BUT_FAILED = 3
STRANGER_NAMES = {
    "HOME",
    "PATH",
    "LANG",
    "TMPDIR",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM",
    "VIBESOAR_REQUIRE_DB",
    "VIBESOAR_TEST_DATABASE_URL",
}
MAKE_NAMES = {
    "MAKEFLAGS",
    "MAKELEVEL",
    "MFLAGS",
    "MAKE_TERMOUT",
    "MAKE_TERMERR",
    "PWD",
    "SHLVL",
    "OLDPWD",
    "_",
}

SCAN_RECORDER = """#!/bin/bash
printf '%s\\n' "$*" >> "{record}/scan.argv"
exec {scan} "$@"
"""

FAKE_GIT = """#!/bin/bash
args=("$@")
while [ ${{#args[@]}} -gt 0 ]; do
  case ${{args[0]}} in
    -C | -c) args=("${{args[@]:2}}") ;;
    -*) args=("${{args[@]:1}}") ;;
    *) break ;;
  esac
done
echo "${{args[0]:-}}" >> "{record}/git.log"
printf '%s\\n' "$*" >> "{record}/git.argv"
exec {git} "$@"
"""

FAKE_UV = """#!/bin/bash
[ "$1" = run ] || exit 64
shift
[ "${{1:-}}" = --no-sync ] && shift
case $1 in
  python) if [ -e "{record}/uv-outside" ]; then echo "{record}/.venv"; else echo "$PWD/.venv"; fi ;;
  ruff) printf 'Settings path: "%s"\\n' "$PWD/pyproject.toml" ;;
  mypy) printf 'LOG:  Config File:            %s\\n' "$PWD/pyproject.toml" ;;
  *) exec "$@" ;;
esac
"""

FAKE_PNPM = """#!/bin/bash
[ "$*" = "root -w" ] || exit 64
echo "{root}/node_modules"
"""

FAKE_GUARD = """#!/bin/bash
printf '%s|%s\\n' "$PWD" "$*" >> "{record}/guard.log"
exec "$@"
"""

MAKEFILE = """SHELL := /bin/bash
setup:
\ttest ! -e .env
\ttest ! -e secrets
\tenv | cut -d= -f1 | sort > {record}/setup.names
\t@test "$$VIBESOAR_TEST_DATABASE_URL" = "{database}"
\tgit config user.name > {record}/setup.identity || true
\techo "VIBESOAR_DATABASE_URL=stand-in" > .env
\tmkdir -p secrets && echo '{{}}' > secrets/dev-secrets.json
\techo setup >> {record}/make.log
check:
\ttest "$$VIBESOAR_REQUIRE_DB" = 1
\techo check >> {record}/make.log
{check_extra}
"""


@dataclass(frozen=True)
class Scratch:
    tooling: Path
    site: Path
    record: Path
    env: dict[str, str]

    def run(self, *args: str, author: str | None = AUTHOR) -> subprocess.CompletedProcess[str]:
        command = [
            "/bin/bash",
            str(self.tooling / "scripts" / "release" / "export-public.sh"),
            *args,
        ]
        if author is not None:
            command += ["--author", author]
        return subprocess.run(  # noqa: S603 - bash with the copied script and fixed arguments
            command, cwd=self.tooling, env=self.env, capture_output=True, text=True, check=False
        )

    def git(self, *args: str, cwd: Path | None = None) -> str:
        return subprocess.run(  # noqa: S603 - the real git with fixed arguments
            [REAL_GIT, *args],
            cwd=cwd or self.tooling,
            env={**self.env, "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            check=True,
        ).stdout

    def commit(self, message: str) -> None:
        self.git("add", "--all")
        self.git(
            "-c",
            "user.name=Scratch",
            "-c",
            "user.email=scratch@knots.example",
            "commit",
            "-qm",
            message,
        )

    def lines(self, name: str) -> list[str]:
        path = self.record / name
        return path.read_text().splitlines() if path.exists() else []


def _write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)


def _scratch(tmp_path: Path, check_extra: str = "") -> Scratch:
    tooling = tmp_path / "tooling"
    record = tmp_path / "record"
    bin_dir = tmp_path / "bin"
    site = tmp_path / "site"
    record.mkdir()
    _write(tooling / "scripts" / "release" / "export-public.sh", SCRIPT.read_text(), 0o755)
    _write(
        tooling / "scripts" / "orchestration" / "guard.sh", FAKE_GUARD.format(record=record), 0o755
    )
    _write(
        tooling / "Makefile",
        MAKEFILE.format(record=record, database=DATABASE_URL, check_extra=check_extra),
    )
    _write(tooling / ".gitignore", ".env\nsecrets/\n/var/\n/build/\nout/\n")
    _write(tooling / "README.md", "KNOTS scratch repository\n")
    _write(tooling / "docs" / "guide.md", "# Guide\n")
    _write(tooling / "bin" / "tool.sh", "#!/bin/sh\necho tool\n", 0o755)
    _write(bin_dir / "vs-repo-lint", SCAN_RECORDER.format(record=record, scan=REAL_SCAN), 0o755)
    _write(bin_dir / "git", FAKE_GIT.format(record=record, git=REAL_GIT), 0o755)
    _write(bin_dir / "uv", FAKE_UV.format(record=record), 0o755)
    _write(site / "site.env", f"{SITE_KEY}={PLANTED_VALUE}\n", 0o600)
    _write(site / "private-words.txt", f"# fictional\n{DENIED_WORD}\n", 0o600)
    home = tmp_path / "home"
    home.mkdir()
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "HOME": str(home),
        "TMPDIR": str(tmp_path),
        "VIBESOAR_TEST_DATABASE_URL": DATABASE_URL,
        "VIRTUAL_ENV": str(tooling / ".venv"),
        "SHOULD_NOT_REACH_THE_CHECK": "1",
    }
    scratch = Scratch(tooling=tooling, site=site, record=record, env=env)
    scratch.git("init", "-q", "-b", "main")
    scratch.git("config", "user.name", LOCAL_IDENTITY)
    scratch.commit("scratch: first")
    _write(tooling / "README.md", "edited in the working tree only\n")
    _write(tooling / "notes.txt", "untracked and not ignored\n")
    _write(tooling / ".env", "ignored and never exported\n")
    _write(tooling / "var" / "state.txt", "ignored run state\n")
    return scratch


@pytest.fixture
def scratch(tmp_path: Path) -> Scratch:
    return _scratch(tmp_path)


def _own_lines(result: subprocess.CompletedProcess[str]) -> list[str]:
    """The script's own lines, not those of the scratch Makefile's recipes."""
    return [
        line for line in (result.stdout + result.stderr).splitlines() if line.startswith("export")
    ]


def _export(scratch: Scratch) -> Path:
    return scratch.tooling.parent / "export"


def test_the_export_is_one_commit_of_the_tracked_tree(scratch: Scratch) -> None:
    export = _export(scratch)
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == 0, result.stderr
    commit = scratch.git("rev-parse", "HEAD", cwd=export).strip()
    assert f"export: commit {commit}" in result.stdout
    assert "export: files 7" in result.stdout
    assert "export: scan clean, with the site file and the deny list" in result.stdout
    assert "export: check passed" in result.stdout
    assert scratch.git("rev-list", "--all", "--count", cwd=export).strip() == "1"
    assert scratch.git("rev-parse", "HEAD^{tree}", cwd=export) == scratch.git(
        "rev-parse", "main^{tree}"
    )
    assert scratch.git("ls-files", cwd=export).split() == scratch.git("ls-files").split()
    assert (export / "README.md").read_text() == "KNOTS scratch repository\n"
    assert os.access(export / "bin" / "tool.sh", os.X_OK)
    assert not [line for line in _own_lines(result) if str(scratch.tooling.parent) in line]
    assert sorted(p.name for p in export.iterdir()) == [
        ".git",
        ".gitignore",
        "Makefile",
        "README.md",
        "bin",
        "docs",
        "scripts",
    ]


def test_author_and_committer_are_the_given_author_at_the_export_time_in_utc(
    scratch: Scratch,
) -> None:
    export = _export(scratch)
    assert scratch.run(str(export), "--site-dir", str(scratch.site)).returncode == 0
    shown = scratch.git(
        "log", "-1", "--format=%an|%ae|%cn|%ce|%ad|%cd|%B", "--date=raw", cwd=export
    )
    name, email, committer, committer_email, authored, committed, message = shown.split("|", 6)
    assert (name, email, committer, committer_email) == (
        AUTHOR_NAME,
        AUTHOR_EMAIL,
        AUTHOR_NAME,
        AUTHOR_EMAIL,
    )
    assert authored == committed
    assert authored.endswith(" +0000")
    assert message.strip() == "KNOTS: initial public commit"
    assert LOCAL_IDENTITY not in scratch.git("cat-file", "-p", "HEAD", cwd=export)


def test_the_new_repository_has_no_remote_no_hooks_no_reflog_and_no_identity(
    scratch: Scratch,
) -> None:
    export = _export(scratch)
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == 0, result.stderr
    git_dir = export / ".git"
    assert scratch.git("remote", cwd=export) == ""
    config = scratch.git("config", "--file", str(git_dir / "config"), "--list")
    assert not [
        line
        for line in config.splitlines()
        if line.split(".")[0] in {"remote", "user", "branch", "include"}
    ]
    assert not (git_dir / "logs").exists()
    assert not (git_dir / "hooks").exists() or not any((git_dir / "hooks").iterdir())
    assert scratch.git("symbolic-ref", "HEAD", cwd=export).strip() == "refs/heads/main"
    assert scratch.git("for-each-ref", "--format=%(refname)", cwd=export).split() == [
        "refs/heads/main"
    ]
    subcommands = set(scratch.lines("git.log"))
    assert {"init", "archive", "commit-tree", "update-ref"} <= subcommands
    assert not {"push", "fetch", "remote", "clone", "pull", "send-pack", "submodule"} & subcommands
    assert "export: no remote, nothing pushed" in result.stdout


def test_setup_and_check_run_through_the_guard_in_a_strangers_environment(scratch: Scratch) -> None:
    export = _export(scratch)
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == 0, result.stderr
    assert scratch.lines("guard.log") == [
        f"{scratch.tooling}|make --no-print-directory -C {export} setup",
        f"{scratch.tooling}|make --no-print-directory -C {export} check",
    ]
    assert scratch.lines("make.log") == ["setup", "check"]
    assert set(scratch.lines("setup.names")) - MAKE_NAMES <= STRANGER_NAMES
    assert scratch.lines("setup.identity") == []
    assert "export: root git toplevel: ." in result.stdout
    assert "export: tree unchanged by setup and check" in result.stdout
    assert not (export / ".env").exists()
    assert not (export / "secrets").exists()
    assert scratch.git("status", "--porcelain", "--ignored", cwd=export) == ""
    assert DATABASE_URL not in result.stdout + result.stderr


def test_every_tool_resolves_to_the_exports_own_root(tmp_path: Path) -> None:
    scratch = _scratch(tmp_path)
    export = _export(scratch)
    _write(scratch.tooling / "pyproject.toml", "[tool.uv.workspace]\nmembers = []\n")
    _write(scratch.tooling / "pnpm-workspace.yaml", "packages: []\n")
    _write(tmp_path / "bin" / "pnpm", FAKE_PNPM.format(root=export), 0o755)
    scratch.commit("scratch: workspaces")
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == 0, result.stderr
    for line in (
        "export: root git toplevel: .",
        "export: root uv environment: .venv",
        "export: root ruff settings: pyproject.toml",
        "export: root mypy config: pyproject.toml",
        "export: root pnpm workspace: node_modules",
    ):
        assert line in result.stdout
    assert not [line for line in _own_lines(result) if str(tmp_path) in line]


def test_a_tool_that_resolves_outside_the_export_stops_before_the_check(tmp_path: Path) -> None:
    scratch = _scratch(tmp_path)
    export = _export(scratch)
    _write(scratch.tooling / "pyproject.toml", "[tool.uv.workspace]\nmembers = []\n")
    scratch.commit("scratch: workspace")
    (scratch.record / "uv-outside").touch()
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == EXPORTED_BUT_FAILED
    assert "uv environment resolves outside the export" in result.stderr
    assert "export: check not run: a tool resolves outside the export" in result.stdout
    assert scratch.lines("make.log") == ["setup"]


def _real_scan_and_uv(scratch: Scratch) -> None:
    """The real rule and the real uv, without the pass-through and the stand-in."""
    assert REAL_SCAN.is_file(), "vs-repo-lint is not in this environment"
    assert REAL_UV is not None, "uv is not on PATH"
    bin_dir = Path(scratch.env["PATH"].split(":")[0])
    for name, real in (("vs-repo-lint", REAL_SCAN), ("uv", Path(REAL_UV))):
        (bin_dir / name).unlink()
        (bin_dir / name).symlink_to(real)


def test_a_planted_private_value_stops_the_export_without_printing_it(scratch: Scratch) -> None:
    _write(
        scratch.tooling / "docs" / "hosts.md", f"# Hosts\n\nThe git server is {PLANTED_VALUE}.\n"
    )
    scratch.commit("scratch: a private value")
    _real_scan_and_uv(scratch)
    export = _export(scratch)
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == REFUSED
    assert "docs/hosts.md:3" in result.stdout
    assert SITE_KEY in result.stdout
    assert "the private scan found values" in result.stderr
    assert PLANTED_VALUE not in result.stdout + result.stderr
    assert not [line for line in _own_lines(result) if str(scratch.tooling.parent) in line]
    assert not export.exists()
    assert scratch.lines("guard.log") == []


def test_a_word_of_the_deny_list_stops_the_export_without_printing_it(scratch: Scratch) -> None:
    _write(scratch.tooling / "docs" / "about.md", f"# About\n\nBuilt at {DENIED_WORD.lower()}.\n")
    scratch.commit("scratch: a denied word")
    export = _export(scratch)
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == REFUSED
    assert "docs/about.md:3" in result.stdout
    assert "line 2 of the deny list private-words.txt" in result.stdout
    assert DENIED_WORD.lower() not in (result.stdout + result.stderr).lower()
    assert not export.exists()


def test_a_site_file_others_may_read_stops_the_export(scratch: Scratch) -> None:
    (scratch.site / "site.env").chmod(0o644)
    export = _export(scratch)
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == REFUSED
    assert "the private scan could not run (exit 2)" in result.stderr
    assert PLANTED_VALUE not in result.stdout + result.stderr
    assert not export.exists()
    assert scratch.lines("guard.log") == []


def test_a_tracked_file_that_gitignore_ignores_is_refused_by_its_path(scratch: Scratch) -> None:
    _write(scratch.tooling / "var" / "orchestration" / "handoffs" / "findings.md", "a handoff\n")
    scratch.git("add", "--force", "var/orchestration/handoffs/findings.md")
    scratch.commit("scratch: a tracked file under an ignored folder")
    export = _export(scratch)
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == REFUSED
    assert (
        "a tracked file that .gitignore ignores: var/orchestration/handoffs/findings.md"
        in result.stderr
    )
    assert "var/state.txt" not in result.stderr
    assert not export.exists()
    assert scratch.lines("scan.argv") == []


def test_the_export_refuses_without_the_site_files_unless_allowed(scratch: Scratch) -> None:
    (scratch.site / "private-words.txt").unlink()
    export = _export(scratch)
    refused = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert refused.returncode == REFUSED
    assert "the site folder has no private-words.txt" in refused.stderr
    assert not export.exists()
    allowed = scratch.run(str(export), "--site-dir", str(scratch.site), "--allow-no-site")
    assert allowed.returncode == 0, allowed.stderr
    assert "export: scan clean, without the owner's site files (--allow-no-site)" in allowed.stdout
    assert scratch.lines("scan.argv") == [f"--root {export} private"]
    assert "holds no site file and no deny list" not in allowed.stdout + allowed.stderr


def test_the_default_site_folder_is_the_checkouts_infra_site(scratch: Scratch) -> None:
    result = scratch.run(str(_export(scratch)))
    assert result.returncode == REFUSED
    assert "the site folder has no site.env private-words.txt" in result.stderr


@pytest.mark.parametrize(
    "author", [None, "", "no-email", "Name <not-an-email>", "<a@b.example>", "Name a@b.example"]
)
def test_the_author_is_required_and_never_taken_from_git_config(
    scratch: Scratch, author: str | None
) -> None:
    result = scratch.run(str(_export(scratch)), "--site-dir", str(scratch.site), author=author)
    assert result.returncode == USAGE
    assert not _export(scratch).exists()


def test_an_ignored_folder_inside_the_checkout_is_a_valid_target(scratch: Scratch) -> None:
    export = scratch.tooling / "var" / "public-export"
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == 0, result.stderr
    assert scratch.git("rev-parse", "--show-toplevel", cwd=export).strip() == str(export)
    assert "export: root git toplevel: ." in result.stdout
    assert scratch.git("status", "--porcelain").splitlines() == [" M README.md", "?? notes.txt"]


def test_an_existing_empty_folder_is_a_valid_target(scratch: Scratch) -> None:
    export = _export(scratch)
    export.mkdir()
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == 0, result.stderr


def _untrack_build_from_the_index(scratch: Scratch) -> None:
    scratch.git("rm", "-q", "--cached", "build/keep.txt")
    (scratch.tooling / "build" / "keep.txt").unlink()


def _delete_build_from_the_disk(scratch: Scratch) -> None:
    (scratch.tooling / "build" / "keep.txt").unlink()


def _leave_as_committed(scratch: Scratch) -> None:
    assert scratch.tooling.is_dir()


@pytest.mark.parametrize(
    ("target", "prepare", "reason"),
    [
        ("notes", _leave_as_committed, "does not ignore it"),
        ("docs/export", _leave_as_committed, "does not ignore it"),
        ("build", _delete_build_from_the_disk, "tracked paths of the working tree around it"),
        ("build", _untrack_build_from_the_index, "inside tracked paths of main"),
        (".git/export", _leave_as_committed, "inside a .git folder"),
    ],
)
def test_a_tracked_or_unignored_folder_inside_the_checkout_is_refused(
    scratch: Scratch, target: str, prepare: Callable[[Scratch], None], reason: str
) -> None:
    _write(scratch.tooling / "build" / "keep.txt", "tracked under an ignored folder\n")
    scratch.git("add", "--force", "build/keep.txt")
    scratch.commit("scratch: a tracked file under build")
    prepare(scratch)
    before = scratch.git("status", "--porcelain", "--ignored")
    result = scratch.run(str(scratch.tooling / target), "--site-dir", str(scratch.site))
    assert result.returncode == REFUSED
    assert reason in result.stderr
    assert scratch.git("status", "--porcelain", "--ignored") == before


def test_a_folder_that_is_not_empty_is_refused(scratch: Scratch) -> None:
    export = _export(scratch)
    _write(export / "kept.txt", "someone else's file\n")
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == REFUSED
    assert "not empty" in result.stderr
    assert [p.name for p in export.iterdir()] == ["kept.txt"]


def test_an_unknown_ref_is_refused(scratch: Scratch) -> None:
    result = scratch.run(
        str(_export(scratch)), "--site-dir", str(scratch.site), "--ref", "no-such-ref"
    )
    assert result.returncode == REFUSED
    assert not _export(scratch).exists()


def test_a_tree_that_would_not_be_byte_identical_is_refused(scratch: Scratch) -> None:
    _write(scratch.tooling / ".gitattributes", "docs/guide.md export-ignore\n")
    scratch.commit("scratch: an export-ignore attribute")
    export = _export(scratch)
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == REFUSED
    assert "differs from main's" in result.stderr
    assert not export.exists()


def test_a_check_that_changes_a_tracked_file_fails_and_the_export_is_restored(
    tmp_path: Path,
) -> None:
    scratch = _scratch(
        tmp_path, check_extra="\techo changed >> README.md\n\techo new > generated.txt"
    )
    export = _export(scratch)
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == EXPORTED_BUT_FAILED
    assert "setup or check changed the tree:  M README.md" in result.stderr
    assert "setup or check changed the tree: ?? generated.txt" in result.stderr
    assert "export: tree changed by setup or check" in result.stdout
    assert scratch.git("status", "--porcelain", "--ignored", cwd=export) == ""
    assert (export / "README.md").read_text() == "KNOTS scratch repository\n"


def test_a_failing_check_is_reported_and_the_commit_is_kept(tmp_path: Path) -> None:
    scratch = _scratch(tmp_path, check_extra="\tfalse")
    export = _export(scratch)
    result = scratch.run(str(export), "--site-dir", str(scratch.site))
    assert result.returncode == EXPORTED_BUT_FAILED
    assert "export: check failed (exit 2)" in result.stdout
    assert scratch.git("rev-list", "--all", "--count", cwd=export).strip() == "1"
    assert not (export / ".env").exists()


UPDATE_SUBJECT = "KNOTS: public update"
CONTENT_MARKER = "content-that-is-never-printed-z4k"


def _published(scratch: Scratch, tmp_path: Path) -> tuple[Path, str]:
    """A first export, pushed to a scratch bare repository that plays the public one."""
    first = tmp_path / "export-1"
    result = scratch.run(str(first), "--site-dir", str(scratch.site))
    assert result.returncode == 0, result.stderr
    bare = tmp_path / "published.git"
    scratch.git("init", "-q", "--bare", "-b", "main", str(bare))
    scratch.git("push", "-q", str(bare), "main", cwd=first)
    return bare, scratch.git("rev-parse", "HEAD", cwd=first).strip()


def _update(
    scratch: Scratch, export: Path, onto: str, published: Path, *extra: str
) -> subprocess.CompletedProcess[str]:
    return scratch.run(
        str(export),
        "--site-dir",
        str(scratch.site),
        "--onto",
        onto,
        "--published",
        str(published),
        *extra,
    )


def _change(scratch: Scratch, title: str, name: str = "new.md") -> None:
    _write(scratch.tooling / "docs" / name, f"# {title}\n")
    scratch.commit(title)


def test_two_exports_in_a_row_fast_forward_on_the_published_history(
    scratch: Scratch, tmp_path: Path
) -> None:
    bare, first = _published(scratch, tmp_path)
    _change(scratch, "[OS-900] A new guide")
    export = tmp_path / "export-2"
    result = _update(scratch, export, first, bare)
    assert result.returncode == 0, result.stderr
    new = scratch.git("rev-parse", "HEAD", cwd=export).strip()
    assert scratch.git("rev-list", "--count", "HEAD", cwd=export).strip() == "2"
    assert scratch.git("rev-parse", "HEAD^", cwd=export).strip() == first
    assert scratch.git("rev-parse", "HEAD^{tree}", cwd=export) == scratch.git(
        "rev-parse", "main^{tree}"
    )
    scratch.git("push", "-q", str(bare), "main", cwd=export)
    assert scratch.git("rev-parse", "main", cwd=bare).strip() == new
    assert scratch.git("rev-list", "--count", "main", cwd=bare).strip() == "2"
    assert f"export: onto {first}" in result.stdout
    assert "export: since the private commit found from the record" in result.stdout
    assert "export: check passed" in result.stdout
    assert not [line for line in _own_lines(result) if str(tmp_path) in line]


def test_an_update_keeps_the_export_free_of_remotes_and_fetches_only_the_local_clone(
    scratch: Scratch, tmp_path: Path
) -> None:
    bare, first = _published(scratch, tmp_path)
    _change(scratch, "[OS-900] A new guide")
    export = tmp_path / "export-2"
    assert _update(scratch, export, first, bare).returncode == 0
    assert scratch.git("remote", cwd=export) == ""
    assert not (export / ".git" / "logs").exists()
    assert not (export / ".git" / "FETCH_HEAD").exists()
    assert scratch.git("for-each-ref", "--format=%(refname)", cwd=export).split() == [
        "refs/heads/main"
    ]
    subcommands = set(scratch.lines("git.log"))
    assert {"fetch", "ls-remote", "commit-tree"} <= subcommands
    assert not {"push", "remote", "clone", "pull", "send-pack"} & subcommands
    transports = [
        line
        for line in scratch.lines("git.argv")
        if " fetch " in f" {line} " or " ls-remote " in f" {line} "
    ]
    assert transports
    for line in transports:
        assert "protocol.allow=never" in line
        assert str(bare) in line
        assert "://" not in line


def test_the_scan_runs_on_the_new_tree_and_on_the_message(scratch: Scratch, tmp_path: Path) -> None:
    bare, first = _published(scratch, tmp_path)
    _change(scratch, "[OS-900] A new guide")
    export = tmp_path / "export-2"
    result = _update(scratch, export, first, bare)
    assert result.returncode == 0, result.stderr
    scans = scratch.lines("scan.argv")
    assert scans[-2] == f"--root {export} --site-dir {scratch.site} private"
    assert scans[-1].startswith(f"--root {tmp_path}/export-message.")
    assert scans[-1].endswith(f" --site-dir {scratch.site} private")
    assert not list(tmp_path.glob("export-message.*"))
    assert (
        "export: scan clean, with the site file and the deny list; commit message clean"
        in result.stdout
    )


def test_a_planted_value_in_the_new_tree_stops_the_update(scratch: Scratch, tmp_path: Path) -> None:
    bare, first = _published(scratch, tmp_path)
    _write(scratch.tooling / "docs" / "hosts.md", f"# Hosts\n\nThe server is {PLANTED_VALUE}.\n")
    scratch.commit("scratch: hosts")
    export = tmp_path / "export-2"
    result = _update(scratch, export, first, bare)
    assert result.returncode == REFUSED
    assert "docs/hosts.md:3" in result.stdout
    assert "in the export" in result.stderr
    assert PLANTED_VALUE not in result.stdout + result.stderr
    assert not export.exists()


def test_the_message_lists_the_private_titles_without_their_commit_ids(
    scratch: Scratch, tmp_path: Path
) -> None:
    bare, first = _published(scratch, tmp_path)
    earlier = scratch.git("rev-parse", "--short", "main").strip()
    _change(scratch, "[OS-901] The guide gains a page", "a.md")
    _change(scratch, f"Revert {earlier}, which broke the guide", "b.md")
    _change(scratch, "[OS-901] The guide gains a page", "c.md")
    export = tmp_path / "export-2"
    result = _update(scratch, export, first, bare)
    assert result.returncode == 0, result.stderr
    message = scratch.git("log", "-1", "--format=%B", cwd=export).strip().splitlines()
    assert message == [
        UPDATE_SUBJECT,
        "",
        "Changes since the last public commit:",
        "",
        "- [OS-901] The guide gains a page",
        "- Revert <commit>, which broke the guide",
    ]
    for private in scratch.git("rev-list", "--all").split():
        assert private[:7] not in "\n".join(message)
    assert (
        "export: message 2 private title(s) since the last export, 1 commit id(s) replaced"
        in result.stdout
    )


def test_a_message_file_replaces_the_titles_and_is_scrubbed_too(
    scratch: Scratch, tmp_path: Path
) -> None:
    bare, first = _published(scratch, tmp_path)
    _change(scratch, "[OS-900] A new guide")
    private = scratch.git("rev-parse", "main").strip()
    message_file = tmp_path / "message.txt"
    message_file.write_text(f"KNOTS: the guide\n\nWritten by hand after {private[:9]}.\n")
    export = tmp_path / "export-2"
    result = _update(scratch, export, first, bare, "--message-file", str(message_file))
    assert result.returncode == 0, result.stderr
    message = scratch.git("log", "-1", "--format=%B", cwd=export)
    assert message.strip() == "KNOTS: the guide\n\nWritten by hand after <commit>."
    assert "export: message from --message-file, 1 commit id(s) replaced" in result.stdout


def test_a_private_value_in_a_title_stops_the_update_without_printing_it(
    scratch: Scratch, tmp_path: Path
) -> None:
    bare, first = _published(scratch, tmp_path)
    _write(scratch.tooling / "docs" / "new.md", "# A clean page\n")
    scratch.commit(f"Move the git server to {PLANTED_VALUE}")
    export = tmp_path / "export-2"
    result = _update(scratch, export, first, bare)
    assert result.returncode == REFUSED
    assert "commit-message.txt:5" in result.stdout
    assert SITE_KEY in result.stdout
    assert "in the commit message" in result.stderr
    assert PLANTED_VALUE not in result.stdout + result.stderr
    assert not export.exists()
    assert not list(tmp_path.glob("export-message.*"))
    assert len(scratch.lines("guard.log")) == 2


def test_a_published_main_that_moved_ahead_is_refused(scratch: Scratch, tmp_path: Path) -> None:
    bare, first = _published(scratch, tmp_path)
    contributor = tmp_path / "contributor"
    scratch.git("clone", "-q", str(bare), str(contributor))
    _write(contributor / "CONTRIBUTED.md", "a public contribution\n")
    scratch.git("add", "--all", cwd=contributor)
    scratch.git(
        "-c",
        "user.name=Contributor",
        "-c",
        "user.email=contributor@knots.example",
        "commit",
        "-qm",
        "A public contribution",
        cwd=contributor,
    )
    scratch.git("push", "-q", "origin", "main", cwd=contributor)
    _change(scratch, "[OS-900] A new guide")
    export = tmp_path / "export-2"
    result = _update(scratch, export, first, bare)
    assert result.returncode == REFUSED
    assert "is not an ancestor of the new commit: a push would need force" in result.stderr
    assert not export.exists()


def test_an_onto_outside_the_published_main_is_refused(scratch: Scratch, tmp_path: Path) -> None:
    bare, _first = _published(scratch, tmp_path)
    _change(scratch, "[OS-900] A new guide")
    export = tmp_path / "export-2"
    result = _update(scratch, export, "0" * 40, bare)
    assert result.returncode == REFUSED
    assert "--onto is not a commit of the published main" in result.stderr
    assert not export.exists()


def _the_private_repository(scratch: Scratch, tmp_path: Path) -> Path:
    return scratch.tooling


def _a_clone_of_it(scratch: Scratch, tmp_path: Path) -> Path:
    clone = tmp_path / "private-clone"
    scratch.git("clone", "-q", str(scratch.tooling), str(clone))
    return clone


@pytest.mark.parametrize(
    ("published", "reason"),
    [
        (_the_private_repository, "is this private repository"),
        (_a_clone_of_it, "holds commits of this private repository"),
    ],
)
def test_the_private_history_is_never_published(
    scratch: Scratch,
    tmp_path: Path,
    published: Callable[[Scratch, Path], Path],
    reason: str,
) -> None:
    _change(scratch, "[OS-900] A new guide")
    onto = scratch.git("rev-parse", "main~1").strip()
    export = tmp_path / "export-2"
    result = _update(scratch, export, onto, published(scratch, tmp_path))
    assert result.returncode == REFUSED
    assert reason in result.stderr
    assert not export.exists()


def test_a_published_commit_missing_from_the_record_is_found_by_its_tree(
    scratch: Scratch, tmp_path: Path
) -> None:
    bare, first = _published(scratch, tmp_path)
    (scratch.tooling / "var" / "release" / "public-exports.tsv").unlink()
    _change(scratch, "[OS-900] A new guide")
    result = _update(scratch, tmp_path / "export-2", first, bare)
    assert result.returncode == 0, result.stderr
    assert "export: since the private commit found by its tree" in result.stdout
    assert "export: message 1 private title(s) since the last export" in result.stdout


def test_an_unknown_start_is_refused_unless_named(scratch: Scratch, tmp_path: Path) -> None:
    public = tmp_path / "public"
    _write(public / "README.md", "a public history the private one never had\n")
    scratch.git("init", "-q", "-b", "main", str(public))
    scratch.git("add", "--all", cwd=public)
    scratch.git(
        "-c",
        "user.name=Public",
        "-c",
        "user.email=public@knots.example",
        "commit",
        "-qm",
        "Public",
        cwd=public,
    )
    onto = scratch.git("rev-parse", "HEAD", cwd=public).strip()
    _change(scratch, "[OS-900] A new guide")
    export = tmp_path / "export-2"
    refused = _update(scratch, export, onto, public)
    assert refused.returncode == REFUSED
    assert "is unknown" in refused.stderr
    assert "(name it with --since)" in refused.stderr
    assert not export.exists()
    named = _update(scratch, export, onto, public, "--since", "main~1")
    assert named.returncode == 0, named.stderr
    assert "export: since the private commit found from --since" in named.stdout


def test_an_update_with_nothing_to_publish_is_refused(scratch: Scratch, tmp_path: Path) -> None:
    bare, first = _published(scratch, tmp_path)
    export = tmp_path / "export-2"
    result = _update(scratch, export, first, bare)
    assert result.returncode == REFUSED
    assert "nothing to publish" in result.stderr
    assert not export.exists()


def test_every_export_is_recorded_privately(scratch: Scratch, tmp_path: Path) -> None:
    bare, first = _published(scratch, tmp_path)
    exported_from = scratch.git("rev-parse", "main").strip()
    _change(scratch, "[OS-900] A new guide")
    export = tmp_path / "export-2"
    assert _update(scratch, export, first, bare).returncode == 0
    record = scratch.tooling / "var" / "release" / "public-exports.tsv"
    assert record.stat().st_mode & 0o777 == 0o600
    rows = [line.split("\t") for line in record.read_text().splitlines()]
    assert [row[:2] for row in rows] == [
        [first, exported_from],
        [
            scratch.git("rev-parse", "HEAD", cwd=export).strip(),
            scratch.git("rev-parse", "main").strip(),
        ],
    ]
    assert all(row[2].endswith("Z") for row in rows)
    assert scratch.git("status", "--porcelain", "--", "var") == ""


def test_an_update_prints_and_keeps_the_paths_it_changes_never_their_contents(
    scratch: Scratch, tmp_path: Path
) -> None:
    bare, first = _published(scratch, tmp_path)
    scratch.git("checkout", "-q", "--", "README.md")
    (scratch.tooling / "notes.txt").unlink()
    _write(scratch.tooling / "docs" / "new.md", f"# New\n\n{CONTENT_MARKER}\n")
    _write(scratch.tooling / "docs" / "guide.md", f"# Guide\n\n{CONTENT_MARKER}\n")
    (scratch.tooling / "bin" / "tool.sh").unlink()
    scratch.commit("[OS-903] The guide moves on")
    export = tmp_path / "export-2"
    result = _update(scratch, export, first, bare)
    assert result.returncode == 0, result.stderr
    short = scratch.git("rev-parse", "--short=12", "HEAD", cwd=export).strip()
    expected = ["D\tbin/tool.sh", "M\tdocs/guide.md", "A\tdocs/new.md"]
    assert "export: changes 1 added, 1 removed, 1 changed" in result.stdout
    assert [line for line in result.stdout.splitlines() if line.startswith("export: change ")] == [
        f"export: change {line}" for line in expected
    ]
    assert f"export: paths var/release/public-export-{short}.paths" in result.stdout
    paths = scratch.tooling / "var" / "release" / f"public-export-{short}.paths"
    assert paths.stat().st_mode & 0o777 == 0o600
    assert paths.read_text().splitlines() == expected
    assert CONTENT_MARKER not in result.stdout + result.stderr


@pytest.mark.parametrize(
    "args",
    [
        ("--onto", "0" * 40),
        ("--published", "published.git"),
        ("--since", "main"),
        ("--message-file", "message.txt"),
    ],
)
def test_the_update_options_need_onto_and_published_together(
    scratch: Scratch, args: tuple[str, ...]
) -> None:
    result = scratch.run(str(_export(scratch)), "--site-dir", str(scratch.site), *args)
    assert result.returncode == USAGE
    assert not _export(scratch).exists()


def test_a_published_url_is_refused_without_any_transport(scratch: Scratch) -> None:
    result = scratch.run(
        str(_export(scratch)),
        "--site-dir",
        str(scratch.site),
        "--onto",
        "0" * 40,
        "--published",
        "https://git.knots.example/knots.git",
    )
    assert result.returncode == REFUSED
    assert "never a URL" in result.stderr
    assert not {"fetch", "ls-remote"} & set(scratch.lines("git.log"))
    assert not _export(scratch).exists()
