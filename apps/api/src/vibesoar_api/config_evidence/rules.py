"""Who reads the evidence and the point in time: code, never content (G17).

ADR 0017 section 5: ``config.evidence_read`` is for ``auditor`` and ``platform_admin``.
The question "could person X do Y on item Z at time T" is an auditor's (C13): it names a
work item and a person, which is business data a platform admin does not get (NFR-04,
C5). Deny by default: anyone else is 403 ``no_rule``.
"""

from enum import StrEnum

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import ErrorCode, Role


class EvidenceBasis(StrEnum):
    """Why the caller may read: recorded with every read."""

    AUDITOR = "auditor"
    PLATFORM_ADMIN = "platform_admin"


def _forbidden() -> ApiError:
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})


def reader(principal: Principal) -> EvidenceBasis:
    """``auditor`` first (read only, everything), then ``platform_admin``; 403 otherwise."""
    if Role.AUDITOR in principal.roles:
        return EvidenceBasis.AUDITOR
    if Role.PLATFORM_ADMIN in principal.roles:
        return EvidenceBasis.PLATFORM_ADMIN
    raise _forbidden()


def require_auditor(basis: EvidenceBasis) -> None:
    """A question about a person and a work item: auditors only."""
    if basis is not EvidenceBasis.AUDITOR:
        raise _forbidden()


def with_read_counts(basis: EvidenceBasis) -> bool:
    """Platform admins read the impact report without read counts (ADR 0017 section 5)."""
    return basis is EvidenceBasis.AUDITOR
