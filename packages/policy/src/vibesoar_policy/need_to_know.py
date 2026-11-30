"""Need-to-know envelopes in entity attributes, for example the UEBA HR signals (NFR-07).

Rule, for every reader of entity attributes (the API's entity routes, enrichment, exports):

1. A top-level attribute whose value is an object with ``"restricted": true`` is a
   restricted envelope. It names a ``needToKnow`` topic and a ``classification``.
   Attributes named in ``ALWAYS_RESTRICTED`` (``uebaHr``) are envelopes whatever they
   contain, so a malformed value under such a key is masked, never shown.
2. The envelope is shown only to a subject that holds a working business role
   (not ``platform_admin``, not ``auditor``), the topic and clearance for the envelope's
   classification. The topic is held through the grant ``need-to-know:<topic>``
   (``need-to-know:hr`` for UEBA), or through a team: the active version's
   ``needToKnow.<topic>.grantedToTeams`` names a team whose IdP groups the subject is in,
   and one of the subject's roles is among the topic's ``roles`` (ADR 0017 C14; the
   shipped baseline grants no topic to any team).
3. Everyone else gets ``{"restricted": true, "needToKnow": <topic>, "masked": true}``.
   Every scored user has an envelope, so the marker reveals nothing.
4. Anything malformed (no topic, unknown classification) is masked for everyone.

Callers that show an envelope unmasked must audit that read (NFR-06);
``redact_attributes`` returns the keys it left unmasked for that purpose.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from pydantic import JsonValue

from vibesoar_contracts.enums import Classification
from vibesoar_policy.active import active_attributes, active_policy
from vibesoar_policy.baseline import BASELINE
from vibesoar_policy.classification import cleared_for
from vibesoar_policy.model import Subject

NEED_TO_KNOW_PREFIX = "need-to-know:"
HR_TOPIC = "hr"
HR_GRANT = f"{NEED_TO_KNOW_PREFIX}{HR_TOPIC}"
"""The grant a subject needs to read HR signals."""

UEBA_HR_ATTRIBUTE = "uebaHr"
ALWAYS_RESTRICTED = frozenset({UEBA_HR_ATTRIBUTE})
"""Attribute keys that are restricted even if their value does not say so (fail closed)."""

ROLES_WITH_NEED_TO_KNOW = BASELINE.roles_with_need_to_know
"""Alias of ``BASELINE.roles_with_need_to_know`` (CF-010; decision code reads
``active_policy()``): ``auditor`` never sees restricted data unmasked, ``platform_admin``
no business data."""


def need_to_know_grant(topic: str) -> str:
    return f"{NEED_TO_KNOW_PREFIX}{topic}"


def is_restricted_envelope(value: JsonValue) -> bool:
    return isinstance(value, dict) and value.get("restricted") is True


def is_restricted_attribute(key: str, value: JsonValue) -> bool:
    return key in ALWAYS_RESTRICTED or is_restricted_envelope(value)


def may_read(subject: Subject, envelope: JsonValue) -> bool:
    """Whether ``subject`` may see the envelope unmasked. Malformed means no."""
    if not isinstance(envelope, dict) or envelope.get("restricted") is not True:
        return False
    topic = envelope.get("needToKnow")
    raw_classification = envelope.get("classification")
    if not isinstance(topic, str) or not topic or not isinstance(raw_classification, str):
        return False
    try:
        classification = Classification(raw_classification)
    except ValueError:
        return False
    return (
        bool(subject.roles & active_policy().roles_with_need_to_know)
        and holds_topic(subject, topic)
        and cleared_for(subject, classification)
    )


def holds_topic(subject: Subject, topic: str) -> bool:
    """The subject holds ``topic``: by its grant, or through a team of the active version
    that holds it, with one of the topic's roles (never above the ceiling in code, G13)."""
    if need_to_know_grant(topic) in subject.grants:
        return True
    attributes = active_attributes()
    holder = attributes.need_to_know.get(topic)
    if holder is None or not holder.granted_to_teams:
        return False
    if not subject.roles & holder.roles & active_policy().roles_with_need_to_know:
        return False
    groups = frozenset(subject.group_ids)
    return any(
        team in holder.granted_to_teams and spec.idp_groups & groups
        for team, spec in attributes.teams.items()
    )


def masked(envelope: JsonValue) -> dict[str, JsonValue]:
    topic = envelope.get("needToKnow") if isinstance(envelope, dict) else None
    return {
        "restricted": True,
        "needToKnow": topic if isinstance(topic, str) and topic else None,
        "masked": True,
    }


@dataclass(frozen=True)
class Redacted:
    attributes: dict[str, JsonValue]
    revealed: tuple[str, ...]
    """Keys of the envelopes shown unmasked, in attribute order. Each needs an audit record."""


def redact(attributes: Mapping[str, JsonValue], subject: Subject) -> Redacted:
    """A copy of ``attributes`` with every envelope the subject may not read masked."""
    result: dict[str, JsonValue] = {}
    revealed: list[str] = []
    for key, value in attributes.items():
        if not is_restricted_attribute(key, value):
            result[key] = value
        elif may_read(subject, value):
            result[key] = value
            revealed.append(key)
        else:
            result[key] = masked(value)
    return Redacted(attributes=result, revealed=tuple(revealed))


def redact_attributes(
    attributes: Mapping[str, JsonValue], subject: Subject
) -> dict[str, JsonValue]:
    """Like ``redact`` but only the attributes."""
    return redact(attributes, subject).attributes
