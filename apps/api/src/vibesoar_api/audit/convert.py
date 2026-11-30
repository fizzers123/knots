"""Turn chain records and verify results into the contract models (``vibesoar_contracts.audit``)."""

from vibesoar_audit.chain import ChainedRecord, VerifyResult
from vibesoar_contracts.audit import AuditRecord, BrokenLink, VerifyReport


def record_from_chained(record: ChainedRecord) -> AuditRecord:
    f = record.fields
    return AuditRecord(
        seq=f.seq,
        at=f.at,
        actor_id=f.actor_id,
        action=f.action,
        resource=f.resource,
        outcome=f.outcome,
        source_ip=f.source_ip,
        details=f.details,
        prev_hash=f.prev_hash,
        hash=record.hash,
    )


def report_from_result(result: VerifyResult) -> VerifyReport:
    broken = result.broken
    return VerifyReport(
        ok=result.ok,
        checked=result.checked,
        head_seq=result.head_seq,
        head_hash=result.head_hash,
        broken=(
            BrokenLink(
                seq=broken.seq, reason=broken.reason, expected=broken.expected, found=broken.found
            )
            if broken is not None
            else None
        ),
    )
