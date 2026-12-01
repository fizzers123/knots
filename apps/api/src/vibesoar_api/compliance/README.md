# Compliance and reporting (`vibesoar_api.compliance`, VS-027)

Control frameworks with evidence queries and reporting clocks for FINMA, Swiss ISG (BACS) and DORA. The data and the rules live in `packages/compliance` (see its README). **Decision support, not legal advice. Compliance must validate the regime data before production use.** KNOTS never submits a report: a person submits it and records the authority reference here.

## Routes (all under `/api/v1`, paths and models from `vibesoar_contracts.routes`)

| Operation | Route | Notes |
|---|---|---|
| `listControlFrameworks`, `getControlFramework` | `GET /compliance/frameworks[/{frameworkId}]` | Reference data, any authenticated caller |
| `listReportingRegimes` | `GET /reporting/regimes` | Reference data, any authenticated caller |
| `listReportingDeadlines` | `GET /reporting/deadlines` | Unmet deadlines of every readable ticket, earliest first. Obligations that apply always count; undecided ones while the ticket is open; not applicable ones never. A breach's data-subject clock that needs no notice stays in it with `notRequired` (AN-059); one met by a notice sent leaves it |
| `listReportingObligations` | `GET /tickets/{ticketId}/reporting` | One per regime for the ticket's type. Undecided ones are `pending` with a live suggestion and evidence links; their clocks already run |
| `decideReportingAssessment` | `PUT /tickets/{ticketId}/reporting/{regimeId}/assessment` | The human decision. `applies` needs a criterion; unknown criteria answer `422` (`details.field`). The first positive decision sets the `classified` anchor; `not applicable` clears it and is refused with `409 submissions_recorded` once submissions exist. An identical decision changes nothing |
| `createReportDraft` | `POST /tickets/{ticketId}/reporting/{regimeId}/drafts` | Markdown draft from the ticket and its entity graph, CID removed. Not stored; the event keeps its hash |
| `createReportSubmission` | `POST /tickets/{ticketId}/reporting/{regimeId}/submissions` | Records a submission made outside KNOTS. `409`: `assessment_not_applies`, `previous_submission_missing` (for example a DORA intermediate before the initial), `duplicate_submission` (same rule and reference), `draft_not_approved` (privacy regimes, below). `422` for an unknown rule, a time more than 5 minutes in the future, or `delay_reason_required` (`details.field: delayReason`, every regime, below) |

Every deadline in the answers carries its rule's `kind`: `target` is written out, `statutory` (the default) is left out of the JSON, in the obligations and in the deadline overview alike (ADR 0028 PD5).

## The privacy regimes (AN-011, ADR 0028 PD3 and PD5)

**The reasons for a delay, for every regime** (AN-011 for the privacy regimes; AN-051 for FINMA, ISG and DORA too). A submission recorded with `submittedAt` **after** the due time of a `statutory` rule needs `delayReason`, else `422 delay_reason_required` (`details.field: delayReason`); at the due instant itself it is on time. The due time is the rule's computed `dueAt` (the earliest of its offsets whose anchor is known; hours exact, days and months in the regime calendar's time zone, a weekend extension in it too; for a running clock the earlier of both versions' due times, and statutory if either version says so). A rule that an earlier submission met in time (a later phase under the same rule), a `target` and a rule without a due time yet never need reasons. A reason of whitespace only counts as none; the reason is stored trimmed. It is plain text (rendered escaped, never as markdown), stored with the submission (`report_submissions.delay_reason`, migration 0051), returned as `submissions[].delayReason` (masked like the rationale on a `cid` ticket without need-to-know), never logged; the event carries only `delayReasonSha256` and `late` (every regime).

| Regime | Statutory rules (a late one needs reasons) | Due |
| --- | --- | --- |
| `finma` | `initial`, `full` | 24 h, 72 h after `discovered` |
| `ch-isg` | `initial`, `completion` | 24 h after `discovered`; 14 days (Europe/Zurich) after the latest `initial` submission |
| `dora` | `initial`, `intermediate`, `final` | the earlier of 4 h after `classified` and 24 h after `discovered`; 72 h after `initial`, 1 month after `intermediate`, both moved to 12:00 Europe/Berlin of the next business day |
| `gdpr-art33` | `notification` | 72 h after `discovered` |

The bank targets (`gdpr-art33:follow_up`, every `fadp-art24` rule, `gdpr-art34:communication`) never need reasons.

A regime whose `ticketTypes` include `data_breach` (`fadp-art24`, `gdpr-art33`, `gdpr-art34`; `privacy.is_privacy_regime`, decided by the data) gets one more check on `createReportSubmission`, after the reasons:

1. **An approved draft.** The breach must have a draft for that regime and rule that the controller's DPO team approved under four-eyes, or an approved notice for a rule the regime data marks `satisfiedByNotice` in every version in flight (`met_by_notice`, passed as `notice_rule`; AN-051), else `409 draft_not_approved`. The routes ask `privacy.breach_records()` (the `BreachRecords` protocol). **Until AN-013 merges, its only implementation `NoBreachRecords` refuses every privacy submission** (fail closed) and gives no assessment; **AN-013 replaces `privacy.DEFAULT_RECORDS` with its draft store** (`breach_drafts`, `breach_notices`) and its assessment reader (`breach_facts`, which feeds the breach signals of `vibesoar_compliance` into the suggestions). Tests set another one with `use_breach_records`.

**The data-subject clocks (AN-059).** For a regime decided as applying, a clock the regime data marks `satisfiedByNotice` in every version in flight (`met_by_notice`) and not met by a submission is marked from the breach records (`BreachRecords.notice_states`, `privacy.NoticeState`): **met** at the first notice recorded as sent (`metAt`, later than `dueAt` when sent late), else **not required** while the signed-off revision decides that nobody is informed (`notRequired`: `subjectInformation` `no` or `dispensed`, the `ground`, the `revision`, `decidedBy` the signer, `decidedAt`). That is exactly what the breach's closure counts. Which clock is dispensed is regime data, so no regime id is in the code, and the regimes need no new field. No due time changes: a reversal (a later revision) lapses the mark and the clock runs with the due time its anchors give. `notRequired` carries enums, ids and times only, never the assessment's rationale, which stays behind the breach assessment's sensitive read. `obligation(..., notice=)` and `with_notice` do it; the obligation, `listReportingDeadlines` and the breach register pass it, the submission's lateness check and the drafts do not need it.

**The dispensation's sign-off time follows a masked breach (AN-110).** `notRequired.decidedAt` is the instant the DPO signed the revision off, and signing off moves the breach's `updatedAt` in that instant. Where the breach masks its dates for the reader (`updatedAt` or `closedAt` among its masked fields), the obligation answers (`listReportingObligations`, `decideReportingAssessment`, `createReportSubmission`) and `listReportingDeadlines` withhold it (`null`), as the breach register does (AN-107): an obligation names `deadlines.notRequired.decidedAt` in its `maskedFields`, an overview item `notRequired.decidedAt`. The DPO who signed it off keeps the time of their own act. The rule is AN-107's (`breaches.times.dispensation_time_withheld`), asked through `privacy.BreachRecords.withholds_dispensation_time`, because this module cannot import the breach module; without the breach module (`NoBreachRecords`) every sign-off time is withheld (fail closed). It decides from the loaded ticket and the reader alone, so withholding adds no statement (`tests/compliance/masked_breach`, 1 and 5 breaches). The time is replaced before the answer is validated again, so no error carries it; events never carried it. A reader who reads every value gets the obligations byte for byte as before; every overview item now carries `maskedFields` (`[]` for them), its only change.

## Authorization and confidentiality

- Per-ticket routes load the ticket with `tickets.service.require_readable` (row level security plus `ticket.read`); a hidden ticket answers `404`. An unknown regime, or one that does not apply to the ticket's type, answers `404`.
- Decisions, drafts and submissions need `ticket.update` (working the ticket); auditors read but get `403`.
- `reporting_obligations` and `report_submissions` have no row level security, so they are only ever read for tickets the caller may read.
- The entity graph of a ticket starts at its activity `entityRef`s, action run targets and entity ids in context data, follows edges for two hops and adds entities named in attributes (a mail's sender domain and IP). It applies `entities.get_visibility_rule`, so it never shows or traverses what the caller may not see.
- The rationale is free text: on a `cid` ticket it is masked without need-to-know, and reading the obligations of a `cid` ticket is audited. A masked obligation names what was replaced in `maskedFields` (AN-079): `assessment.rationale` when there is one, `submissions.delayReason` when a submission has a reason; `[]` for a reader with need to know. Events carry a hash of the rationale and of the draft, never the text.

## Test items (LV-013)

A work item tagged `testing` (canaries, rehearsals, LIVE L9) has **no reporting obligation** (`vibesoar_policy.testing.reporting_applies`): `listReportingObligations` answers `[]`, `listReportingDeadlines` leaves it out, and decisions, drafts and submissions answer `404` like a regime that does not apply. Tests: `test_testing_items.py`.

## Events

One outbox event per mutation, aggregate `ticket`, turned into one activity entry and one audit record:

| Event | Payload |
|---|---|
| `reporting.assessed` | `regimeId`, `status`, `criteriaMet`, `suggestedApplies`, `rationaleSha256` |
| `reporting.draft_created` | `regimeId`, `ruleId`, `cidRemoved`, `textSha256` |
| `reporting.submitted` | `regimeId`, `ruleId`, `submissionId`, `submittedAt`, `authorityReference`; `delayReasonSha256` when reasons were given; `late` for a privacy regime |

## Configuration

`VIBESOAR_COMPLIANCE_DATA_DIR`: the data directory (`frameworks/`, `regimes/`). Without it the shipped demo data is used. Edits are picked up on the next request; invalid data answers `500 internal` until fixed.

Once the configuration domain `compliance` is loaded in the process (FT-050, ADR 0017 CF-052), the version in PROD decides instead of the directory (`active_compliance()`); it changes only through the life cycle, with the compliance officer's approval. `versions.started_catalogs` finds the version each obligation started under (the activation in force when its work item was created, version 1 for older items; its stored value checked against its hash, 409 `hash_mismatch` otherwise), and every deadline is the earlier of that version's and the current one's (`vibesoar_compliance.config.in_flight`). A regime the current version dropped, or no longer applies to the item's type, keeps its running obligations: `service.regimes_in_flight` lists the current regimes, then those only the starting version has, for the ticket's obligations, the deadline overview and the assessment, draft and submission routes (FT-090); obligations that start after the promotion no longer get it. The overview still scans only the ticket types the current version names (every version has a regime for incidents, `no_regime_for_incidents`). An installation's own directory that decides anything else holds the domain's baseline (`config/holds.py`, `legacy_values_differ`).

## Tests

`apps/api/tests/compliance/` uses a throwaway database, seeds SEC-INC-48213 with its graph from `packages/compliance/tests/data/sec-inc-48213.json` and runs every request as `app_rw`. The app serves a temporary copy of the data, so tests can edit a regime and watch the clock change.
