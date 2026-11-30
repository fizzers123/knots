"""The printable page: every value is literal text in its cell (CF-024)."""

from vibesoar_api.config_evidence.page import esc, markdown, page
from vibesoar_contracts.config import ConfigEvidence
from vibesoar_contracts.fixtures import VALID
from vibesoar_markdown import render


def test_a_cell_never_becomes_markup() -> None:
    """An autolink stays text, and so does an entity."""
    hostile = "a | b `c` *d* [e](http://x.example) <http://y.example> &lt; ![f](g)\nh"
    cell = esc(hostile)
    assert "\n" not in cell
    html = render(f"| x |\n|---|\n| {cell} |\n")
    assert html.count("<td>") == 1
    for forbidden in ("<a ", "<code>", "<em>", "<img", "href"):
        assert forbidden not in html
    assert "&lt;http://y.example&gt;" in html
    assert "&amp;lt;" in html


def test_empty_values_and_flags() -> None:
    assert [esc(None), esc(""), esc([]), esc(True), esc(False)] == ["—", "—", "—", "yes", "no"]


def test_every_example_bundle_renders() -> None:
    for example in VALID[ConfigEvidence]:
        bundle = ConfigEvidence.model_validate(example)
        text = markdown(bundle)
        assert text.startswith(f"# Evidence: RBAC version {bundle.version.version}")
        document = page(bundle)
        assert document.startswith("<!doctype html>")
        assert "<script" not in document
