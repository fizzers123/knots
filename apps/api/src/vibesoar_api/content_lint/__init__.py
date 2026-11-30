"""The content lint where content enters (AN-071): the findings of the engine of AN-070 at
sync for notebooks, legacy flows and connector action scripts, stored per content hash, the
``lint`` check of every promotion gate, and the audited waiver of one blocking finding.
See ``README.md``.

The router is loaded on first access: the life cycles (``notebooks``, ``flows``,
``connector_content``) import this package's facts, and its routes import them back."""

from fastapi import APIRouter


def __getattr__(name: str) -> APIRouter:
    if name == "router":
        from vibesoar_api.content_lint.routes import router

        return router
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)
