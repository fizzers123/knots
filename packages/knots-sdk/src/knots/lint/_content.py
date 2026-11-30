"""The front ends: notebook and script bytes as the :class:`Content` the checks read."""

import ast
from typing import Final

from knots.lint._model import Content, ContentKind, PythonUnit
from knots.notebook import Notebook, NotebookError

MAX_SCRIPT_BYTES: Final = 64 * 1024
"""``vibesoar_contracts.connector_content.MAX_SCRIPT_BYTES`` (a copy; a test keeps them
equal): the engine also runs in the sandbox, which imports no contract."""


def parsed(cell: int | None, source: str) -> PythonUnit:
    try:
        return PythonUnit(cell, source, ast.parse(source))
    except SyntaxError as error:
        return PythonUnit(cell, source, None, error.lineno)


def notebook_content(notebook: Notebook, stem: str | None = None) -> Content:
    kind = ContentKind.NOTEBOOK if notebook.is_knots_notebook else ContentKind.LEGACY_FLOW
    units = tuple(parsed(cell.index, cell.source) for cell in notebook.code_cells)
    return Content(kind, units, notebook, stem)


def notebook_bytes_content(data: bytes, stem: str | None = None) -> Content:
    try:
        notebook = Notebook.parse(data)
    except NotebookError as error:
        return Content(ContentKind.NOTEBOOK, unreadable=f"the notebook cannot be read: {error}")
    return notebook_content(notebook, stem)


def script_content(text: str) -> Content:
    return Content(ContentKind.ACTION_SCRIPT, (parsed(None, text),))


def script_bytes_content(data: bytes) -> Content:
    if len(data) > MAX_SCRIPT_BYTES:
        return Content(
            ContentKind.ACTION_SCRIPT,
            unreadable=f"the script is larger than {MAX_SCRIPT_BYTES} bytes",
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return Content(ContentKind.ACTION_SCRIPT, unreadable="the script is not UTF-8 text")
    return script_content(text)
