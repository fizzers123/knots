from pathlib import Path

from lint_repository import ROOT, commit, git, scratch_repository, write, write_baseline

from vibesoar_lint.baseline import BASELINE_FILE, history_raises, ratchet_raises


def test_the_first_version_is_free_and_shrinking_passes(tmp_path: Path) -> None:
    root = scratch_repository(tmp_path)
    write_baseline(root, {"a.py": 5, "b.py": 2})
    commit(root, "the baseline")
    write_baseline(root, {"a.py": 3})
    commit(root, "a cleanup")
    assert ratchet_raises(root) == []


def test_a_commit_that_raises_an_entry_is_refused(tmp_path: Path) -> None:
    root = scratch_repository(tmp_path)
    write_baseline(root, {"a.py": 2})
    commit(root, "the baseline")
    write_baseline(root, {"a.py": 3, "new.py": 1})
    raising = commit(root, "a new comment")
    write_baseline(root, {"a.py": 3, "new.py": 1})
    commit(root, "something else")
    found = history_raises(root)
    assert [(r.revision, r.paths) for r in found] == [(raising, ("a.py", "new.py"))]


def test_an_uncommitted_raise_is_refused(tmp_path: Path) -> None:
    root = scratch_repository(tmp_path)
    write_baseline(root, {"a.py": 2})
    commit(root, "the baseline")
    write_baseline(root, {"a.py": 4})
    assert [(r.revision, r.paths) for r in ratchet_raises(root)] == [("working tree", ("a.py",))]


def test_deleting_and_recreating_the_baseline_is_a_raise(tmp_path: Path) -> None:
    root = scratch_repository(tmp_path)
    write_baseline(root, {"a.py": 2})
    commit(root, "the baseline")
    (root / BASELINE_FILE).unlink()
    commit(root, "deleted")
    write_baseline(root, {"a.py": 9})
    recreated = commit(root, "recreated higher")
    assert [r.revision for r in history_raises(root)] == [recreated]


def test_a_merge_is_compared_with_its_first_parent(tmp_path: Path) -> None:
    root = scratch_repository(tmp_path)
    write_baseline(root, {"a.py": 2, "b.py": 2})
    commit(root, "the baseline")
    git(root, "checkout", "--quiet", "-b", "cleanup")
    write_baseline(root, {"a.py": 1, "b.py": 2})
    commit(root, "a cleanup")
    git(root, "checkout", "--quiet", "-b", "raising", "main")
    write_baseline(root, {"a.py": 2, "b.py": 3})
    commit(root, "a raise")
    git(root, "checkout", "--quiet", "main")
    write(root, "unrelated.txt", "main moves on\n")
    commit(root, "main moves on")
    git(root, "merge", "--quiet", "--no-ff", "cleanup", "-m", "merge the cleanup")
    assert history_raises(root) == []
    git(root, "merge", "--quiet", "--no-ff", "-X", "theirs", "raising", "-m", "merge the raise")
    merge = git(root, "rev-parse", "HEAD").strip()
    assert [(r.revision, r.paths) for r in history_raises(root)] == [(merge, ("a.py", "b.py"))]


def test_the_repository_never_raised_its_baseline() -> None:
    assert ratchet_raises(ROOT) == []
