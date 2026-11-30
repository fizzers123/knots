"""The commit-before-answer harness of BD-011 and BD-012 (``tests/notebooks/committing.py``)
for this folder's tests (FT-002), one harness for every life cycle.

pytest imports the notebook tests as the package ``notebooks`` (``--import-mode=importlib``,
root ``apps/api/tests``); this module registers that package the same way when only these
tests run (as ``tests/notebook_drafts/conftest.py`` does), so both runs share one module.
"""

import importlib.util
import sys
from pathlib import Path


def _notebooks_package() -> None:
    if "notebooks" in sys.modules:
        return
    folder = Path(__file__).resolve().parents[1] / "notebooks"
    spec = importlib.util.spec_from_file_location(
        "notebooks", folder / "__init__.py", submodule_search_locations=[str(folder)]
    )
    if spec is None or spec.loader is None:  # pragma: no cover - the folder is ours
        msg = "the notebook tests cannot be loaded"
        raise ImportError(msg)
    module = importlib.util.module_from_spec(spec)
    sys.modules["notebooks"] = module
    spec.loader.exec_module(module)


_notebooks_package()

from notebooks.committing import (  # noqa: E402 - loaded after the notebook test package is registered
    Read,
    as_dict,
    autocommit_session,
    cloned_database,
    post_and_read,
    value_at,
)

__all__ = [
    "Read",
    "as_dict",
    "autocommit_session",
    "cloned_database",
    "post_and_read",
    "value_at",
]
