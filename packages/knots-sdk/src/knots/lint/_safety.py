"""The safety rules of AN-072 (KL-12 to KL-20): waivable, so a finding blocks promotion
(only an audited waiver lifts it, AN-071) but never stops a kernel from loading content;
:meth:`knots.notebook.Notebook.lint` does not see them."""

from typing import Final

from knots.lint import (
    _dynamic,
    _indicators,
    _loops,
    _output,
    _ruff,
    _secrets,
    _size,
    _sleep,
    _swallow,
)
from knots.lint._model import Check, Rule

SAFETY_RULES: Final[tuple[Rule, ...]] = (
    _secrets.RULE,
    _indicators.RULE,
    _loops.RULE,
    _output.RULE,
    _swallow.RULE,
    _dynamic.RULE,
    _sleep.RULE,
    _size.RULE,
    _ruff.RULE,
)
SAFETY_CHECKS: Final[tuple[Check, ...]] = (
    _secrets.check,
    _indicators.check,
    _loops.check,
    _output.check,
    _swallow.check,
    _dynamic.check,
    _sleep.check,
    _size.check,
)
"""KL-20 has no check here: its findings come from ruff's report (:mod:`knots.lint._ruff`)."""
