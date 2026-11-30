"""NB-080: the editor runs one confined code-server per person also with Claude off.

Before, the container started a single code-server with ``--auth none`` on the whole
drafts folder whenever ``KNOTS_EDITOR_AI_ASSISTANT`` was not ``on`` (the compose default):
every platform admin shared one editor, its terminal and every draft. One admin could then
write into another admin's draft, which the other submitted as its author; the writer was
neither author, contributor nor deployer, so the four eyes let the writer promote its own
code. Now the entrypoint always starts the person router, and with the switch off the
router still confines each person's code-server to that person's own home and drafts, with
a password only the router knows."""

from pathlib import Path

import pytest
from knots_claude import people

ENTRYPOINT = (Path(__file__).resolve().parents[2] / "entrypoint.sh").read_text()


def test_the_entrypoint_always_starts_the_person_router() -> None:
    assert ENTRYPOINT.rstrip().endswith("exec /opt/knots/venv/bin/python -I -m knots_claude.people")
    assert "--auth none" not in ENTRYPOINT
    assert "/opt/code-server/bin/code-server" not in ENTRYPOINT
    no_second_way_to_start = 'if [ "${KNOTS_EDITOR_AI_ASSISTANT' not in ENTRYPOINT
    assert no_second_way_to_start


def test_with_claude_off_each_person_is_confined_to_their_own_folders(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KNOTS_EDITOR_AI_ASSISTANT", "off")
    layout = people.Layout()
    for person, other in (("admin1", "admin2"), ("admin2", "admin1")):
        argv = people.code_server_argv(person, layout)
        assert argv[:4] == ["/opt/knots/venv/bin/python", "-I", "-m", "knots_claude.confine"]
        owned = [argv[i + 1] for i, a in enumerate(argv) if a == "--own"]
        assert str(layout.workspace(person)) in owned
        assert all(other not in path for path in owned)
        only_the_persons_drafts = str(layout.workspace(person))
        assert argv[-1] == only_the_persons_drafts
        assert argv[argv.index("--auth") + 1] == "password"
        assert argv[argv.index("--extensions-dir") + 1] == "/opt/knots-editor/extensions"
