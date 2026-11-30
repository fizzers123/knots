from dataclasses import dataclass
from typing import Final

SEVERITY: Final = "blocking"


@dataclass(frozen=True, order=True)
class RuleText:
    id: str
    title: str
    fix: str
    example: str


@dataclass(frozen=True, order=True)
class Finding:
    path: str
    line: int
    rule: RuleText
    message: str
