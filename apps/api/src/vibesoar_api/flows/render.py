"""A committed notebook as reviewers read it: read only, sanitized, nothing executable.

- Markdown cells: rendered on the server with the platform's markdown pipeline
  (markdown-it with HTML disabled, then nh3), as everywhere else (NFR-11).
- Code and raw cells: plain text only, never HTML.
- Outputs: always cleared. The committed version is shown, not an executed one, so no
  output can carry a script, an SVG or record contents.
"""

from knots.notebook import Notebook, sha256

from vibesoar_contracts.flows import MAX_CELL_TEXT, NotebookCell, NotebookCellType, RenderedNotebook
from vibesoar_markdown import render


def rendered(notebook_bytes: bytes) -> RenderedNotebook:
    notebook = Notebook.parse(notebook_bytes)
    cells = [
        NotebookCell(
            index=cell.index,
            cell_type=NotebookCellType(cell.cell_type),
            source=cell.source[:MAX_CELL_TEXT],
            html=render(cell.source) if cell.cell_type == "markdown" else "",
            outputs=[],
        )
        for cell in notebook.cells
    ]
    return RenderedNotebook(notebook_sha256=sha256(notebook_bytes), cells=cells)
