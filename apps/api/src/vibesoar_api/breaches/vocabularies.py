"""What the ``privacy`` version in force offers the breach pages (``getBreachVocabularies``,
AN-014): the controllers, the vocabularies with their labels, the floors of the risk method
and the notice templates (ADR 0028 PD2, PD3, PD6).

Configuration content, never business data, so no sensitive-read record. Deny by default
all the same (NFR-04): 404 until an ``rbac`` version names ``data_breach``, and for a caller
who can neither open a breach (``ticket.update`` on the parent, a working role) nor holds any
right on breaches (``platform_admin``).
"""

from vibesoar_api.breaches import rights
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import not_found
from vibesoar_compliance.privacy import method
from vibesoar_compliance.privacy.compiled import CompiledPrivacy
from vibesoar_contracts.breaches import (
    BreachDataCategory,
    BreachNoticeTemplate,
    BreachRatingFloor,
    BreachSubjectCategoryEntry,
    BreachTemplateSection,
    BreachVocabularies,
    BreachVocabularyEntry,
    NoticeSection,
)
from vibesoar_contracts.enums import TicketType
from vibesoar_policy import Action, active_policy
from vibesoar_policy.engine import ticket_type_enabled


def _may_see(principal: Principal) -> bool:
    if not ticket_type_enabled(TicketType.DATA_BREACH):
        return False
    rules = active_policy().rules
    return rights.has_breach_rights(principal) or any(
        Action.TICKET_UPDATE in rules.get(role, {}) for role in principal.roles
    )


def vocabularies(principal: Principal, privacy: CompiledPrivacy) -> BreachVocabularies:
    if not _may_see(principal):
        raise not_found()
    doc = privacy.breach
    controllers = [
        found
        for found in (method.as_contract(privacy, cid) for cid in sorted(doc.controllers))
        if found is not None
    ]
    return BreachVocabularies(
        validated=doc.validated,
        controllers=controllers,
        data_categories=[
            BreachDataCategory(
                id=cid,
                label=entry.label,
                sensitive=entry.sensitive,
                client_identifying=entry.client_identifying,
            )
            for cid, entry in doc.data_categories.items()
        ],
        subject_categories=[
            BreachSubjectCategoryEntry(id=sid, label=entry.label)
            for sid, entry in doc.subject_categories.items()
        ],
        likely_harms=[
            BreachVocabularyEntry(id=hid, label=entry.label)
            for hid, entry in doc.likely_harms.items()
        ],
        rating_floors=[
            BreachRatingFloor(
                id=fid, categories=list(floor.categories), severity=floor.severity, why=floor.why
            )
            for fid, floor in sorted(doc.risk_method.floors.items())
        ],
        notice_templates=[
            BreachNoticeTemplate(
                id=tid,
                name=template.name,
                sections=[
                    BreachTemplateSection(
                        section=section,
                        heading=template.sections[section].heading,
                        guidance=template.sections[section].guidance,
                    )
                    for section in NoticeSection
                    if section in template.sections
                ],
            )
            for tid, template in doc.notice_templates.items()
        ],
        retention_years=doc.retention.years,
    )
