"""FastAPI dependencies of the identity routes."""

from typing import Annotated

from fastapi import Depends

from vibesoar_api.kernel.queue import Deferrer, defer_with_procrastinate


def get_deferrer() -> Deferrer:
    """How runs reach the worker. Tests override it to execute runs in process."""
    return defer_with_procrastinate


DeferrerDep = Annotated[Deferrer, Depends(get_deferrer)]
