"""The times of a feed whose ticket masks its dates (NFR-07, AN-105).

Where a ticket's ``updatedAt`` or ``closedAt`` is masked for the reader
(``vibesoar_policy.masks_dates`` on the ticket's masked fields, the rule of
``tickets.service.masked_for``), every entry of its feed withholds when it was written and
edited, and its files when they were stored: a system note is written when the ticket
changes, so its time is the masked date, and every other time bounds it by its place in the
feed. Withholding goes through ``vibesoar_policy.mask_fields`` (AN-085, AN-093), and
``maskedFields`` names what was replaced; the feed's order stays.

The feed's page cursor follows (:func:`encode_entry_cursor`): for such a reader it names
the last entry only, never a time, and the server finds that entry's position under the
same visibility as the page. A time cursor from such a reader is refused like a malformed
one, so a crafted time can never sort the hidden entries around it.
"""

import base64
import binascii
from typing import Final
from uuid import UUID

from pydantic import JsonValue, TypeAdapter, ValidationError

from vibesoar_api.activity.policy import ActivityPolicy
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_contracts.activity import ActivityEntry, ActivityEntryMaskedField
from vibesoar_contracts.enums import ErrorCode
from vibesoar_policy import mask_fields, ticket_fields_to_mask
from vibesoar_policy.masking import masks_dates

ENTRY_TIMES: Final = (ActivityEntryMaskedField.CREATED_AT, ActivityEntryMaskedField.EDITED_AT)
FILE_TIME: Final = "createdAt"

_ENTRY_CURSOR = TypeAdapter(tuple[UUID])


def times_withheld(principal: Principal, policy: ActivityPolicy, ticket: LoadedTicket) -> bool:
    """The ticket masks one of its dates for ``principal``: its feed carries no times."""
    if policy.may_reveal(principal, ticket):
        return False
    return masks_dates(ticket_fields_to_mask(ticket.model.classification, ticket.model.cid_fields))


def withhold_times(entry: ActivityEntry) -> ActivityEntry:
    """``entry`` without its times, each named in ``maskedFields`` where it had one. The
    times are replaced before the entry is validated again, so no error can carry one."""
    payload: dict[str, JsonValue] = entry.model_dump(mode="json", by_alias=True)
    named = [str(f) for f in ENTRY_TIMES if payload.get(f) is not None]
    payload = mask_fields(payload, named, reveal=False)
    files = payload.get("attachments")
    if isinstance(files, list) and files:
        payload["attachments"] = [_file_without_time(f) for f in files]
        named.append(str(ActivityEntryMaskedField.ATTACHMENTS_CREATED_AT))
    masked: list[JsonValue] = [str(f) for f in entry.masked_fields]
    payload["maskedFields"] = [*masked, *named]
    return ActivityEntry.model_validate(payload)


def _file_without_time(file: JsonValue) -> JsonValue:
    if isinstance(file, dict):
        return mask_fields(file, [FILE_TIME], reveal=False)
    return file


def encode_entry_cursor(entry_id: UUID) -> str:
    """A cursor that names the last entry of the page and nothing else."""
    raw = _ENTRY_CURSOR.dump_json((entry_id,))
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_entry_cursor(cursor: str) -> UUID | None:
    """The entry a cursor of :func:`encode_entry_cursor` names, or ``None`` when it is
    not one (then it may be a time cursor)."""
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        (entry_id,) = _ENTRY_CURSOR.validate_json(raw)
    except (binascii.Error, ValueError, ValidationError):
        return None
    return entry_id


def invalid_cursor() -> ApiError:
    """The one answer for every cursor that does not lead on: malformed, a time where the
    reader has the dates masked, or an entry the reader does not see."""
    return ApiError(422, ErrorCode.VALIDATION_FAILED, "Invalid cursor", {"field": "cursor"})
