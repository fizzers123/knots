"""One person's editor under Landlock (``confine.py``), on this host's kernel: it reads and
runs the image, writes only its own folders, and cannot read another person's editor
home, signal a process outside its domain or read its environment."""

import os
import signal
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Final

import pytest
from knots_claude import confine

CLAUDE: Final = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.skipif(
    confine.landlock_abi() < confine.MIN_ABI, reason="needs Landlock ABI 6 (as the editor)"
)

CHILD: Final = textwrap.dedent(
    """
    import os, signal, sys
    sys.path.insert(0, sys.argv[1])
    from knots_claude import confine
    own, other, parent = sys.argv[2], sys.argv[3], int(sys.argv[4])
    confine.restrict([own])
    results = {}
    def attempt(name, action):
        try:
            action()
            results[name] = "ok"
        except OSError as error:
            results[name] = type(error).__name__
    attempt("write_own", lambda: open(os.path.join(own, "f"), "w").write("x"))
    attempt("read_other", lambda: open(os.path.join(other, ".credentials.json")).read())
    attempt("list_other", lambda: os.listdir(other))
    attempt("write_other", lambda: open(os.path.join(other, "g"), "w").write("x"))
    attempt("read_etc", lambda: open("/etc/hostname").read())
    attempt("write_tmp", lambda: open("/tmp/knots-confine-test", "w").write("x"))
    attempt("signal_parent", lambda: os.kill(parent, signal.SIGUSR1))
    attempt("environ_parent", lambda: open(f"/proc/{parent}/environ", "rb").read())
    print(repr(results))
    """
)


def test_a_confined_editor_reaches_its_own_folders_only(tmp_path: Path) -> None:
    own = tmp_path / "people" / "admin1"
    other = tmp_path / "people" / "admin2"
    own.mkdir(parents=True)
    other.mkdir(parents=True)
    (other / ".credentials.json").write_text("{}")
    received: list[int] = []
    previous = signal.signal(signal.SIGUSR1, lambda number, _: received.append(number))
    try:
        done = subprocess.run(  # noqa: S603 - our own child
            [sys.executable, "-c", CHILD, str(CLAUDE), str(own), str(other), str(os.getpid())],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
    finally:
        signal.signal(signal.SIGUSR1, previous)
    results = eval(done.stdout.strip())  # noqa: S307 - our own child's repr of a dict
    assert results == {
        "write_own": "ok",
        "read_other": "PermissionError",
        "list_other": "PermissionError",
        "write_other": "PermissionError",
        "read_etc": "ok",
        "write_tmp": "PermissionError",
        "signal_parent": "PermissionError",
        "environ_parent": "PermissionError",
    }
    assert received == []
    assert (own / "f").read_text() == "x"
    assert not (other / "g").exists()


def test_the_domain_is_what_the_readme_says() -> None:
    domain = confine.rules(["/home/knots/people/admin1"])
    assert ("/home/knots/people/admin1", "own") in domain
    assert ("/home", "run") not in domain
    assert {p for p, kind in domain if kind == "own"} == {"/dev", "/home/knots/people/admin1"}
    assert all(not p.startswith(("/home", "/tmp", "/root")) for p, k in domain if k != "own")  # noqa: S108 - paths the rules must leave out, never written


def test_a_link_as_an_own_folder_is_refused(tmp_path: Path) -> None:
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    with pytest.raises(confine.ConfineError):
        confine.restrict([str(tmp_path / "link")])
    with pytest.raises(confine.ConfineError):
        confine.restrict(["relative/path"])
