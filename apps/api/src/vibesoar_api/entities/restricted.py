"""Need-to-know envelopes in entity attributes (NFR-07, NFR-06).

Every entity the API returns goes through ``redact_entities``: restricted envelopes such
as ``attributes.uebaHr`` (HR signals from UEBA) are masked unless
``vibesoar_policy.need_to_know`` allows the caller to read them, and every envelope that
is shown unmasked is written to the audit trail as a sensitive read before the response
leaves.
"""

from collections.abc import Sequence

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.audit import SensitiveResource, record_read
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.entities import Entity
from vibesoar_policy.need_to_know import redact


async def redact_entities(
    session: AsyncSession,
    principal: Principal,
    entities: Sequence[Entity],
    *,
    request: Request | None = None,
) -> list[Entity]:
    """Masked copies of ``entities``. Commits one audit record per unmasked envelope."""
    result: list[Entity] = []
    audited = False
    for entity in entities:
        attributes: dict[str, JsonValue] = dict(entity.attributes)
        redacted = redact(attributes, principal)
        for key in redacted.revealed:
            envelope = attributes[key]
            topic = envelope.get("needToKnow") if isinstance(envelope, dict) else None
            await record_read(
                session,
                principal,
                SensitiveResource.ENTITY,
                entity.id,
                request=request,
                details={"attribute": key, "needToKnow": topic if isinstance(topic, str) else None},
                commit=False,
            )
            audited = True
        result.append(entity.model_copy(update={"attributes": redacted.attributes}))
    if audited:
        await session.commit()
    return result
