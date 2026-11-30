"""Why a configuration document is refused: a closed catalog (CF-011, ADR 0017).

Every refusal names a **schema path** (``roles.platform_admin.actions.ticket.read``,
``approvals.actionRuns.critical[1]``), a **reason** from :class:`RefusalReason` and, when
a guardrail in code refused it, that guardrail (``G1`` to ``G17``). A refusal never
carries a value from the document: a reviewer reads the path in the document itself.
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum

from vibesoar_contracts.config import MAX_FAILURES, ConfigFailure


class Guardrail(StrEnum):
    """The guardrails that stay in code (ADR 0017 section 3). No document switches one off."""

    G1 = "G1"
    """Deny by default: only grants, unknown is an error, missing is denied."""
    G2 = "G2"
    """The classification cap: the document only names the clearance claim."""
    G3 = "G3"
    """CID masking and reveal: reveal at most ``involved``, business roles only."""
    G4 = "G4"
    """Four-eyes and segregation of duties: floors per risk class and request type."""
    G5 = "G5"
    """No self-approval: platform changes and promotions follow code."""
    G6 = "G6"
    """``platform_admin`` has no business data."""
    G7 = "G7"
    """``auditor`` is read only and alone."""
    G8 = "G8"
    """Canary items are read only; ``knots-canary`` is never a listed or mapped team."""
    G9 = "G9"
    """``employee`` is portal only."""
    G10 = "G10"
    """Audit: nothing in a document changes what is audited."""
    G11 = "G11"
    """Watches and mentions never grant access."""
    G12 = "G12"
    """Activation floors: step-up, durations, JIT auto-approval."""
    G13 = "G13"
    """Need-to-know: holders within the ceiling, never ``auditor`` or ``platform_admin``."""
    G14 = "G14"
    """Scope semantics and resource kinds are code; a document only uses them."""
    G15 = "G15"
    """Session limits and MFA: deployment settings with bounds, never content."""
    G16 = "G16"
    """Fail closed: a value that cannot be verified is never used."""
    G17 = "G17"
    """The configuration pipeline's own rights (``config.*``) are code."""


class DomainGuardrail(StrEnum):
    """The guardrails of the later domains, named by their domain's prefix (FT-040). Each
    domain keeps its own closed list here; ``Guardrail`` stays RBAC's G1 to G17.

    - ``SLA1`` to ``SLA6``: the ``sla`` domain (FT-040,
      ``vibesoar_policy.config.sla.guardrails``);
    - ``CON1`` to ``CON4``: the ``connectors`` domain (FT-061,
      ``vibesoar_policy.config.connectors.guardrails``);
    - ``DET1`` to ``DET5``: the ``detection`` domain (FT-030,
      ``vibesoar_policy.config.detection.guardrails``);
    - ``RSP1`` to ``RSP3``: the ``response`` domain (FT-031,
      ``vibesoar_policy.config.response.guardrails``);
    - ``CMP1`` to ``CMP9``: the ``compliance`` domain (FT-050,
      ``vibesoar_compliance.config.guardrails``);
    - ``PRV1`` to ``PRV6``: the ``privacy`` domain (AN-012,
      ``vibesoar_compliance.privacy.guardrails``);
    - ``IRG1``, ``IRG6``, ``IRG8`` and ``INS1`` to ``INS3``: the ``insider`` domain (AN-021,
      ``vibesoar_policy.config.insider.guardrails``);
    - ``LNT1`` to ``LNT7``: the ``lint`` domain (AN-074,
      ``vibesoar_policy.config.lint.guardrails``).
    """

    SLA1 = "SLA1"
    """Every ticket type has a policy, and every policy it names exists."""
    SLA2 = "SLA2"
    """Every clock of a policy can be met by the workflow of each type it applies to."""
    SLA3 = "SLA3"
    """Never longer than the regulatory clock: the assessment of a critical or high
    incident within the earliest initial report (FINMA, ISG, DORA: 24 h)."""
    SLA4 = "SLA4"
    """A more urgent priority never has more time than a less urgent one."""
    SLA5 = "SLA5"
    """Vulnerability days: a more critical host or a higher severity never has more time."""
    SLA6 = "SLA6"
    """Pause states only once the clocks can pause (not yet: none allowed)."""
    CON1 = "CON1"
    """Secret references only, never a value (CG1, NFR-08)."""
    CON2 = "CON2"
    """Egress only to a deployment endpoint or an https URL without credentials, query or
    fragment (CG2, NFR-09)."""
    CON3 = "CON3"
    """The tier-0 products and the staff portal stay code connectors: no instance (K3, CG19)."""
    CON4 = "CON4"
    """Every capability names its ``detect``, ``investigate`` and ``act`` provider; a
    connector provider has an enabled instance."""
    DET1 = "DET1"
    """SG13: the content values stay below the ceilings in code (90 days in all, 1000
    active, 100 per source, a lookback of 7 to 90 days, 50 000 matches a day)."""
    DET2 = "DET2"
    """A width only for the SOC's business roles; the peer step is ``analyst_l2`` or
    ``soc_lead`` (Q2), never empty."""
    DET3 = "DET3"
    """SG1: no severity list names ``high`` or ``critical``; an outcome covers only allowed
    severities; ``downgrade`` only where a lower priority exists (``medium``)."""
    DET4 = "DET4"
    """KN-013's floors of a standing rule: it names its severities, never ``high`` or
    ``critical``; a false-positive rule names sources and kinds and covers ``low`` at most;
    never a reported mail or a portal report."""
    DET5 = "DET5"
    """CTI (ADR 0030 CT4, AN-032): the TLP mapping never names RED and never lowers a TLP's
    floor; the outgoing TLP is never AMBER+STRICT or RED."""
    RSP1 = "RSP1"
    """One document per playbook, named by its ``playbookId``."""
    RSP2 = "RSP2"
    """Plain values: one-line strings, never a placeholder; lists of scalars."""
    RSP3 = "RSP3"
    """``<name>Limit`` and ``<name>Days`` positive integers, ``approvalFromRisk`` a risk
    class, ``excludedServiceTiers`` service tiers each once."""

    CMP1 = "CMP1"
    """Ids are unique (rules, criteria, controls, evidence queries); a document's id is
    its name."""
    CMP2 = "CMP2"
    """Every deadline runs from awareness: a ``discovered`` offset, or a submission of an
    earlier rule that has one."""
    CMP3 = "CMP3"
    """An offset of a deadline is at most a year."""
    CMP4 = "CMP4"
    """At least one regime applies to incidents."""
    CMP5 = "CMP5"
    """Every control in scope maps to a capability; every evidence query it names is
    defined."""
    CMP6 = "CMP6"
    """A regime for ``data_breach`` tickets has a deadline from ``discovered`` (ADR 0028
    PD5, AN-011)."""
    CMP7 = "CMP7"
    """A ``statutory`` rule stays within the legal ceiling stated in the data (and, for
    GDPR Art. 33(1), in code); a statutory rule of a ``data_breach`` regime states its
    ceiling and its source."""
    CMP8 = "CMP8"
    """A ``target`` rule is never longer than 30 days."""
    CMP9 = "CMP9"
    """A rule met by a breach notice (``satisfiedByNotice``) is a ``target`` rule of a
    regime for ``data_breach`` tickets only (AN-051)."""

    PRV1 = "PRV1"
    """Every controller names a DPO team and a jurisdiction (``CH`` or an EU member state)."""
    PRV2 = "PRV2"
    """The risk matrix covers every ``likelihood`` x ``severity`` pair."""
    PRV3 = "PRV3"
    """The floors only raise: a floor names a severity above the lowest and categories of the
    vocabulary, and the matrix never gives a lower rating for a higher severity or
    likelihood."""
    PRV4 = "PRV4"
    """Every notice template has the four required sections (DSV Art. 15(3), GDPR
    Art. 34(2))."""
    PRV5 = "PRV5"
    """Breach documentation is kept at least two years (DSV Art. 15(4))."""
    PRV6 = "PRV6"
    """The vocabularies keep ``client_identifying``, ``special_category``,
    ``criminal_proceedings`` and ``credentials``, with their marks; they may add entries,
    never remove these."""

    IRG1 = "IRG1"
    """Never from UEBA (ADR 0029 IRG1): no trigger kind names a UEBA score, band, verdict or
    factor, enabled or not, and every trigger kind is one of code's (IR2)."""
    IRG6 = "IRG6"
    """No new collection without Legal (IRG6): the collection window stays within its
    ceiling in code (365 days back)."""
    IRG8 = "IRG8"
    """The legal entity must be covered (IRG8): every legal entity has a country code, and
    one outside Switzerland under the Swiss rules carries its warning in ``notes``
    (ADR 0029 Q5)."""
    INS1 = "INS1"
    """The ceilings of IR6: review period 90 days, an extension at most the review period,
    the case at most 365 days, retention after ``no_finding`` 90 days, after
    ``referred_hr`` 10 years."""
    INS2 = "INS2"
    """The ceilings of IR5: a reveal at most 30 days (its default at most its maximum),
    at most 4 named readers."""
    INS3 = "INS3"
    """The references of IR8: the DPIA (FADP Art. 22) and the employee notice (SECO,
    ArGV 3 Art. 5 and 6), both set."""
    LNT1 = "LNT1"
    """A bank rule's id is ``BL-<n>``, once: never a KNOTS (``KL-<n>``) or repository
    (``VL-<n>``) id, so a bank rule never shadows one."""
    LNT2 = "LNT2"
    """A bank rule only adds: no text of it names a KNOTS or repository rule, and its title
    is not a KNOTS rule's (there is no key to disable, waive or lower one)."""
    LNT3 = "LNT3"
    """Every bank rule is waivable: a blocking finding takes the audited waiver path of a
    KNOTS blocking rule, never the unwaivable structural floor."""
    LNT4 = "LNT4"
    """A literal pattern is in the bounded dialect (no backtracking: checked at load)."""
    LNT5 = "LNT5"
    """A rule's bad example finds it, and its good example has no finding at all."""
    LNT6 = "LNT6"
    """A rule's example is a relative path of the content repository: no ``..``, no URL."""
    LNT7 = "LNT7"
    """A rule applies only to the content kinds its kind can read (metadata: notebooks)."""


class RefusalReason(StrEnum):
    """Every reason a document, a compiled value or an access suite is refused.

    In order: the file and the YAML, the schema, the guardrails; group steps and
    group-bound approvers (AN-010, ADR 0028 PD7); insider cases, case roles and legal holds
    (AN-020, ADR 0029); then the later domains: ``sla`` (FT-040), ``compliance`` (FT-050),
    ``connectors`` (FT-061), ``detection`` (FT-030, ADR 0025), ``response`` (FT-031),
    ``privacy`` (AN-012, ADR 0028 PD6), ``insider`` (AN-021, ADR 0029 IR8; its ceilings
    refuse with ``above_ceiling``) and ``lint`` (AN-074).
    """

    TOO_LARGE = "too_large"
    """More than 256 KiB in the domain, or nested deeper than 32 levels (CF-T3)."""
    NOT_UTF8 = "not_utf8"
    YAML_SYNTAX = "yaml_syntax"
    YAML_ANCHOR = "yaml_anchor"
    YAML_ALIAS = "yaml_alias"
    YAML_TAG = "yaml_tag"
    YAML_DIRECTIVE = "yaml_directive"
    MULTIPLE_DOCUMENTS = "multiple_documents"
    EMPTY_DOCUMENT = "empty_document"
    DUPLICATE_KEY = "duplicate_key"
    NON_STRING_KEY = "non_string_key"
    MISSING_DOCUMENT = "missing_document"
    UNKNOWN_DOCUMENT = "unknown_document"
    UNKNOWN_KEY = "unknown_key"
    UNKNOWN_VALUE = "unknown_value"
    MISSING_KEY = "missing_key"
    WRONG_TYPE = "wrong_type"
    INVALID_VALUE = "invalid_value"
    DUPLICATE_VALUE = "duplicate_value"
    TOO_MANY_VALUES = "too_many_values"
    SCHEMA_VERSION = "schema_version"
    KIND_MISMATCH = "kind_mismatch"
    """A role's ``kind`` is fixed in code."""
    EXTENDS_CYCLE = "extends_cycle"
    EXTENDS_OTHER_KIND = "extends_other_kind"
    UNKNOWN_ROLE_SET = "unknown_role_set"
    UNKNOWN_REFERENCE = "unknown_reference"
    """An access suite names a person or resource it does not define."""
    LIKE_CYCLE = "like_cycle"
    ROLE_MISSING = "role_missing"
    EMPTY_ROLE_SET = "empty_role_set"
    RESERVED_CLAIM = "reserved_claim"
    REVEAL_SCOPE_TOO_WIDE = "reveal_scope_too_wide"
    REVEAL_WITHOUT_BUSINESS_ROLE = "reveal_without_business_role"
    REVEAL_BY_TYPE_NOT_ALLOWED = "reveal_by_type_not_allowed"
    """``revealByTicketType`` for another type than ``data_breach`` (AN-046): an insider
    case reveals its subject through its own steps, never through ``cid.reveal``."""
    REVEAL_BY_TYPE_WITHOUT_WORK = "reveal_by_type_without_work"
    """``revealByTicketType`` for a type the role does not work (``workByTicketType``)."""
    BELOW_FLOOR = "below_floor"
    DATA_OWNER_STEP_MISSING = "data_owner_step_missing"
    LAST_STEP_NOT_APPROVER = "last_step_not_approver"
    NOT_APPROVABLE_TYPE = "not_approvable_type"
    NOT_ROUTABLE_TYPE = "not_routable_type"
    ASSIGNED_OUTSIDE_ROUTED = "assigned_outside_routed"
    ROUTED_STEP_NOT_ASSIGNED = "routed_step_not_assigned"
    NOT_AN_APPROVING_ROLE = "not_an_approving_role"
    FIXED_IN_CODE = "fixed_in_code"
    """A value that code sets, not the document (it differs from code)."""
    BUSINESS_DATA_FOR_ADMIN = "business_data_for_admin"
    MUTATING_FOR_AUDITOR = "mutating_for_auditor"
    NOT_FOR_KIND = "not_for_kind"
    """A risk ceiling, type read or approval step for a kind that never has one."""
    SYSTEM_TEAM = "system_team"
    OUTSIDE_PORTAL_CEILING = "outside_portal_ceiling"
    PORTAL_TYPE_NOT_IMPLEMENTED = "portal_type_not_implemented"
    PORTAL_TYPES_OUTSIDE_PORTAL = "portal_types_outside_portal"
    WATCH_WITHOUT_READ = "watch_without_read"
    WATCH_WIDER_THAN_READ = "watch_wider_than_read"
    STEP_UP_FLOOR = "step_up_floor"
    DURATION_ABOVE_CEILING = "duration_above_ceiling"
    DURATION_BELOW_MINIMUM = "duration_below_minimum"
    PAM_ROLE_NOT_AUTO_APPROVABLE = "pam_role_not_auto_approvable"
    PRIORITY_NOT_AUTO_APPROVABLE = "priority_not_auto_approvable"
    EXTRA_CONFLICTS_UNSUPPORTED = "extra_conflicts_unsupported"
    NEED_TO_KNOW_CEILING = "need_to_know_ceiling"
    UNKNOWN_TEAM = "unknown_team"
    SCOPE_NOT_FOR_ACTION = "scope_not_for_action"
    READ_BY_TYPE_WITHOUT_READ = "read_by_type_without_read"
    NOT_ROUND_TRIP = "not_round_trip"
    PIPELINE_RIGHTS_IN_CODE = "pipeline_rights_in_code"
    GROUP_STEP_NOT_BOUND = "group_step_not_bound"
    """A ``group`` step for ``approver`` names a group that ``groupBoundApprovers`` does
    not list: the step would come with the group's global ``approver`` rights."""
    BOUND_GROUP_STEP_NOT_ALLOWED = "bound_group_step_not_allowed"
    """A step naming a bound group among the action-run, blast-radius, request, routed,
    access-session or reclassification steps: the guard denies its members there."""
    BREACH_STEP_NOT_GROUP = "breach_step_not_group"
    """A breach step is a ``group`` step naming the controller's DPO team."""
    GROUP_WITHOUT_GROUP_SCOPE = "group_without_group_scope"
    """``group`` is given exactly for a step of scope ``group``."""
    WORK_BY_TYPE_TOO_WIDE = "work_by_type_too_wide"
    """``workByTicketType`` wider than ``work``."""
    WORK_BY_TYPE_NOT_ALLOWED = "work_by_type_not_allowed"
    """``workByTicketType`` for a type that has general rules (only the per-type-only types)."""
    CASE_ROLE_CEILING = "case_role_ceiling"
    """A case role (``hr_case_officer``, ``legal_counsel``) holds an action beyond its
    ceiling in code, a risk ceiling, a per-type rule or a need-to-know topic."""
    CASE_ROLE_SCOPE_FIXED = "case_role_scope_fixed"
    """A case role action is written with its one scope (``involved`` for the insider
    decisions, ``global`` for opening and legal holds)."""
    CASE_ROLE_STEP_NOT_ALLOWED = "case_role_step_not_allowed"
    """A case role fills only insider and legal hold steps, never a general or breach step."""
    INSIDER_STEPS_MISSING = "insider_steps_missing"
    """A version that enables ``insider_case`` has the steps of a reveal, a collection
    request and an extension."""
    INSIDER_STEP_BELOW_FLOOR = "insider_step_below_floor"
    """A reveal is at least two ``group`` steps, an HR one (``hr_case_officer``) and a Legal
    one (``legal_counsel``); a collection request and an extension at least one Legal
    ``group`` step; a hold's release at least one ``group`` step of ``legal_counsel`` or of
    a bound group's ``approver``."""
    INSIDER_READ_NOT_ALLOWED = "insider_read_not_allowed"
    """``readByTicketType`` of ``insider_case`` for another kind than ``auditor``: the SOC
    sees the stub, the owning team works the case through ``workByTicketType``."""
    INSIDER_WORK_NOT_ALLOWED = "insider_work_not_allowed"
    """``workByTicketType`` of ``insider_case`` for a role outside the topic's ceiling."""
    LATE_ROLE_INCOMPLETE = "late_role_incomplete"
    """A late role configured in one document is configured in all: its row, its place in
    ``defaultOrder``, its duration and step-up; an unconfigured one appears nowhere."""
    TICKET_TYPE_WITHOUT_POLICY = "ticket_type_without_policy"
    UNKNOWN_POLICY = "unknown_policy"
    POLICY_PRIORITY_MISMATCH = "policy_priority_mismatch"
    """A policy assigned to another priority than its own."""
    DUPLICATE_TARGET = "duplicate_target"
    TARGET_NEVER_MET = "target_never_met"
    """A clock no state of the ticket type's workflow can stop."""
    REGULATORY_CLOCK_EXCEEDED = "regulatory_clock_exceeded"
    ASSESSMENT_TARGET_MISSING = "assessment_target_missing"
    PRIORITY_ORDER_INVERTED = "priority_order_inverted"
    VULNERABILITY_ORDER_INVERTED = "vulnerability_order_inverted"
    VULNERABILITY_DAYS_MISSING = "vulnerability_days_missing"
    PAUSE_NOT_SUPPORTED = "pause_not_supported"
    DOCUMENT_ID_MISMATCH = "document_id_mismatch"
    """The id inside ``regime-<id>`` or ``framework-<id>`` is not ``<id>``."""
    DEADLINE_NOT_ANCHORED = "deadline_not_anchored"
    """A deadline that never runs from awareness (it waits for a classification alone)."""
    SUBMISSION_REF_ORDER = "submission_ref_order"
    """A deadline that runs from its own submission or a later rule's."""
    OFFSET_TOO_LONG = "offset_too_long"
    NO_REGIME_FOR_INCIDENTS = "no_regime_for_incidents"
    CONTROL_WITHOUT_CAPABILITY = "control_without_capability"
    UNKNOWN_EVIDENCE_QUERY = "unknown_evidence_query"
    DISCOVERED_DEADLINE_MISSING = "discovered_deadline_missing"
    """CMP6: a ``data_breach`` regime without a deadline that runs from ``discovered``."""
    STATUTORY_CEILING_MISSING = "statutory_ceiling_missing"
    """CMP7: a statutory rule that must state its legal ceiling (or must exist) and does not."""
    STATUTORY_SOURCE_MISSING = "statutory_source_missing"
    """CMP7: a statutory rule of a ``data_breach`` regime without its source in ``notes``."""
    STATUTORY_OVER_CEILING = "statutory_over_ceiling"
    """CMP7: a rule that can be due later than its legal ceiling."""
    TARGET_TOO_LONG = "target_too_long"
    """CMP8: a ``target`` offset that can be longer than 30 days."""
    NOTICE_RULE_NOT_BREACH = "notice_rule_not_breach"
    """CMP9: ``satisfiedByNotice`` on a rule of a regime that applies to other tickets than
    ``data_breach`` (only a breach has notices)."""
    NOTICE_RULE_STATUTORY = "notice_rule_statutory"
    """CMP9: ``satisfiedByNotice`` on a ``statutory`` rule: a notice never meets a legal
    deadline, whose late submission needs its reasons."""
    SECRET_VALUE_IN_CONTENT = "secret_value_in_content"  # noqa: S105 - a refusal code
    """Something that looks like a credential where only a reference may stand."""
    SECRET_REFERENCE_INVALID = "secret_reference_invalid"  # noqa: S105 - a refusal code
    """Not a reference every secrets provider can name (``<a>/<b>``, lowercase words)."""
    SECRET_REFERENCE_NOT_OWN = "secret_reference_not_own"  # noqa: S105 - a refusal code
    """A reference that does not name its own connector, or names another connector, a
    code connector or a KNOTS namespace (FT-090: no instance borrows another's secret)."""
    ENDPOINT_NOT_HTTPS = "endpoint_not_https"
    ENDPOINT_INVALID = "endpoint_invalid"
    """A URL with credentials, a query, a fragment or characters outside its grammar."""
    CODE_CONNECTOR_INSTANCE = "code_connector_instance"
    STEP_PROVIDER_MISSING = "step_provider_missing"
    STEP_PROVIDER_WITHOUT_INSTANCE = "step_provider_without_instance"
    STEP_PROVIDER_NOT_COMBINABLE = "step_provider_not_combinable"
    """``builtin+<connector>`` on a step whose consumer shows one source only (FT-022)."""
    ABOVE_CEILING = "above_ceiling"
    """A content value above its ceiling in code (SG13), or a role's above the document's."""
    WIDTH_FOR_NON_BUSINESS_ROLE = "width_for_non_business_role"
    PEER_WITHOUT_BUSINESS_ROLE = "peer_without_business_role"
    PEER_ROLE_NOT_ALLOWED = "peer_role_not_allowed"
    """Q2: only ``analyst_l2`` and ``soc_lead`` fill the peer step."""
    SUPPRESSION_HIGH_OR_CRITICAL = "suppression_high_or_critical"
    OUTCOME_WIDER_THAN_SEVERITIES = "outcome_wider_than_severities"
    DOWNGRADE_WITHOUT_LOWER_PRIORITY = "downgrade_without_lower_priority"
    STANDING_HIGH_OR_CRITICAL = "standing_high_or_critical"
    STANDING_WITHOUT_SEVERITIES = "standing_without_severities"
    STANDING_FALSE_POSITIVE_TOO_WIDE = "standing_false_positive_too_wide"
    STANDING_REPORTED_MAIL = "standing_reported_mail"
    CTI_RED_MAPPED = "cti_red_mapped"
    CTI_MAPPING_LOWERS = "cti_mapping_lowers"
    CTI_OUTGOING_NEVER_LEAVES = "cti_outgoing_never_leaves"
    DOCUMENT_NOT_ITS_PLAYBOOK = "document_not_its_playbook"
    CONFIG_VALUE_NOT_ALLOWED = "config_value_not_allowed"
    CONFIG_VALUE_OUTSIDE_CEILING = "config_value_outside_ceiling"
    CONTROLLER_WITHOUT_DPO_TEAM = "controller_without_dpo_team"
    CONTROLLER_JURISDICTION_INVALID = "controller_jurisdiction_invalid"
    """Neither ``CH`` nor an EU member state."""
    RISK_MATRIX_INCOMPLETE = "risk_matrix_incomplete"
    FLOOR_RAISES_NOTHING = "floor_raises_nothing"
    """A floor at the lowest severity, or naming no category of the vocabulary."""
    FLOOR_LOWERS_RATING = "floor_lowers_rating"
    """The matrix gives a lower rating for a higher severity or likelihood, so a floor could
    lower a rating."""
    NOTICE_SECTION_MISSING = "notice_section_missing"
    RETENTION_TOO_SHORT = "retention_too_short"
    REQUIRED_ENTRY_MISSING = "required_entry_missing"
    """A vocabulary entry that every version keeps is missing."""
    REQUIRED_MARK_MISSING = "required_mark_missing"
    """A kept entry lost its mark (``sensitive``, ``clientIdentifying``)."""
    TRIGGER_UEBA_NOT_ALLOWED = "trigger_ueba_not_allowed"
    """A trigger kind that names a UEBA score, band, verdict or factor (IRG1)."""
    TRIGGER_KIND_UNKNOWN = "trigger_kind_unknown"
    """A trigger kind that code does not know (IR2's table is code)."""
    LEGAL_ENTITY_WITHOUT_COUNTRY = "legal_entity_without_country"
    LEGAL_ENTITY_WARNING_MISSING = "legal_entity_warning_missing"
    """A legal entity outside Switzerland under the Swiss rules without its warning."""
    DPIA_REFERENCE_MISSING = "dpia_reference_missing"
    EMPLOYEE_NOTICE_REFERENCE_MISSING = "employee_notice_reference_missing"
    RULE_ID_NOT_BANK = "rule_id_not_bank"
    """A bank rule whose id is not ``BL-<n>`` (LNT1)."""
    NAMES_KNOTS_RULE = "names_knots_rule"
    """A bank rule's text names a ``KL-`` or ``VL-`` rule (LNT2)."""
    SHADOWS_KNOTS_RULE = "shadows_knots_rule"
    """A bank rule's title is a KNOTS rule's (LNT2)."""
    BANK_RULE_NOT_WAIVABLE = "bank_rule_not_waivable"
    EXAMPLE_DOES_NOT_FIND = "example_does_not_find"
    """The bad example has no finding of its rule (LNT5)."""
    EXAMPLE_NOT_CLEAN = "example_not_clean"
    """The good example, the paved road, has a finding (LNT5)."""
    EXAMPLE_PATH_INVALID = "example_path_invalid"
    RULE_KIND_NOT_READABLE = "rule_kind_not_readable"
    """A rule applies to a content kind its kind cannot read (LNT7)."""
    PATTERN_TOO_LONG = "pattern_too_long"
    """LNT4, one reason per refusal of ``knots.lint.bank.PatternRefusal`` (same value)."""
    PATTERN_BACKREFERENCE = "pattern_backreference"
    PATTERN_LOOKAROUND = "pattern_lookaround"
    PATTERN_GROUP_CONSTRUCT = "pattern_group_construct"
    PATTERN_NESTED_QUANTIFIER = "pattern_nested_quantifier"
    PATTERN_LAZY_OR_POSSESSIVE = "pattern_lazy_or_possessive"
    PATTERN_REPEAT_TOO_LARGE = "pattern_repeat_too_large"
    PATTERN_TOO_MANY_POSITIONS = "pattern_too_many_positions"
    PATTERN_ANCHOR_POSITION = "pattern_anchor_position"
    PATTERN_MATCHES_EMPTY = "pattern_matches_empty"
    PATTERN_UNSUPPORTED_ESCAPE = "pattern_unsupported_escape"
    PATTERN_UNBALANCED = "pattern_unbalanced"
    PATTERN_BAD_CLASS = "pattern_bad_class"
    PATTERN_TOO_DEEP = "pattern_too_deep"


_SEGMENT = re.compile(r"^[A-Za-z0-9_-]+$")
_MAX_INDEX = 9999


def path_of(document: str, parts: Iterable[str | int]) -> str:
    """The schema path of ``parts`` inside ``document``, for example
    ``path_of("roles", ["roles", "auditor", "actions", "ticket.comment"])`` is
    ``roles.auditor.actions.ticket.comment``.

    A leading part equal to the document name is not repeated (``roles.yaml`` holds a
    ``roles`` key). Dotted keys (action names) become several segments. ASCII only: at the
    first part that is not a plain ASCII key or a list index (a Unicode look-alike, a
    validator's own name), the path stops at its parent.
    """
    items = list(parts)
    if items and items[0] == document:
        items = items[1:]
    path = document
    for part in items:
        if isinstance(part, int):
            if not 0 <= part <= _MAX_INDEX:
                break
            path += f"[{part}]"
            continue
        segments = part.split(".")
        if not all(_SEGMENT.match(segment) for segment in segments):
            break
        path += "." + ".".join(segments)
    return path


@dataclass(frozen=True, order=True)
class Refusal:
    """One refusal: where, why, and the guardrail in code that refused it (if one did)."""

    path: str
    reason: RefusalReason
    guardrail: Guardrail | None = None
    domain_guardrail: DomainGuardrail | None = None
    """A later domain's guardrail (``SLA1``), instead of an RBAC one."""

    @property
    def guardrail_id(self) -> str | None:
        found = self.guardrail or self.domain_guardrail
        return None if found is None else found.value

    def to_failure(self) -> ConfigFailure:
        return ConfigFailure(path=self.path, reason=self.reason.value, guardrail=self.guardrail_id)


def sorted_refusals(refusals: Iterable[Refusal]) -> tuple[Refusal, ...]:
    """Deduplicated, in path order: the same document always gives the same report."""
    return tuple(
        sorted(
            set(refusals),
            key=lambda r: (r.path, r.reason.value, str(r.guardrail), str(r.domain_guardrail)),
        )
    )


class ConfigRefusedError(ValueError):
    """A document, compiled value or suite that is refused. ``refusals`` is never empty."""

    def __init__(self, refusals: Sequence[Refusal]) -> None:
        ordered = sorted_refusals(refusals)
        if not ordered:
            msg = "a refusal names at least one path"
            raise ValueError(msg)
        self.refusals = ordered
        first = ordered[0]
        super().__init__(f"{len(ordered)} refusal(s), first {first.path}: {first.reason.value}")

    def failures(self, limit: int = MAX_FAILURES) -> list[ConfigFailure]:
        """The first ``limit`` refusals as contract failures (``ConfigCheck.failures``)."""
        return [r.to_failure() for r in self.refusals[:limit]]
