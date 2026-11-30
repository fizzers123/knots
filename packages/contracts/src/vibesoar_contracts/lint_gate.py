"""The evidence of the ``lint`` check every promotion gate shows (AN-071).

Its own module so the flow, connector and notebook gate models can carry it without
importing :mod:`vibesoar_contracts.lint` (which builds on the notebook waiver texts).
"""

from typing import Final

from pydantic import Field

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.ids import Uuid

MAX_LINT_WAIVER_IDS: Final = 500


class LintCheckEvidence(ContractModel):
    """What the ``lint`` check shows besides passed or refused: the blocking findings no
    waiver lifts, the warnings (never blocking), and the waivers it passed on."""

    blocking: int = Field(ge=0)
    warnings: int = Field(ge=0)
    waived: int = Field(default=0, ge=0, description="Blocking findings a waiver lifts now.")
    waiver_ids: list[Uuid] = Field(default_factory=list, max_length=MAX_LINT_WAIVER_IDS)


__all__ = ["LintCheckEvidence"]
