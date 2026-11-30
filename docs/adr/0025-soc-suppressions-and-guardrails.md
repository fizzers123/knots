# ADR 0025: SOC suppressions inside guardrails the owners set

- Status: Accepted (2026-11-13). Proposed in FT-030 step 1 (2026-11-12); the user decided Q1 to Q4 on 2026-11-13 ("Decisions of the user" below). Built in FT-030 step 2a (the domain, the records, the matching, the version 1 proof) and step 2b (the API, approvals, the sweep, the review trigger, the evidence report, the UI)
- Builds on: ADR 0017 (configuration as versioned content; domain `detection`, CF-050; domain `response`, CF-055), ADR 0018 CG10 (content may only raise the risk class and lower the blast radius), ADR 0013 (the signal store), ADR 0024 (owner teams), KN-013 (`suppressions.yaml`), LV-013 (canary signals), NFR-05, NFR-06, NFR-07, NFR-12, NFR-16
- Changes: the KN-013 suppression table (`apps/worker/src/vibesoar_worker/detection/suppressions.yaml`) moves into the `detection` domain as `standing.yaml`, with the same values. Nothing else changes until a suppression is created.

## Context

The user asked for "an easy but compliant way for the SOC to suppress things; maybe each playbook should allow for a config JSON where guardrails and config have to be set."

**What a bank's SOC is used to.** The two products a Swiss bank's SOC most likely runs both have suppressions:

- **Microsoft Defender XDR, alert tuning** (formerly alert suppression, [Investigate alerts, "Tune an alert"](https://learn.microsoft.com/en-us/defender-xdr/investigate-alerts)). A rule names the service and detection sources and up to 200 conditions on evidence (file, process, IP, URL and so on). Its action is *Hide alert* (no incident; the alert stays in `AlertInfo` and `AlertEvidence` for hunting), *Resolve alert*, or *Set as behavior*. The analyst can create a rule from the alert page. The documentation describes no expiry: a rule runs until someone turns it off. Microsoft warns: "use alert tuning with caution", and recommends turning off the built-in rule that auto-resolves reported mails.
- **Splunk Enterprise Security, suppression rules for findings** ([ES 8.5, "Create suppression rules"](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.5/investigations/create-suppression-rules-for-findings-in-splunk-enterprise-security); [ES 3.x, notable event suppression](https://docs.splunk.com/Documentation/ES/3.2/User/NotableEventSuppression)). A rule is an SPL search filter with an optional expiration time. Suppressed findings are still created and indexed, and still counted in the "Suppression audit" dashboard, which shows how many events are suppressed and by whom ([ES audit dashboards](https://docs.splunk.com:443/Documentation/ES/3.2/User/Audit)).

So a bank's SOC expects four things: a suppression created from the alert, scoped by source and evidence, an outcome other than delete, and an audit view of what was hidden. What neither product enforces, and what a bank's internal audit and FINMA (Circular 2023/1, controlled ICT changes) ask about, is a limit on how wide and how long a suppression may be, and a second person before it takes effect. Each product is also only one source: an analyst cannot suppress across Sentinel, FortiAnalyzer and Defender in one place.

**What KNOTS has today.** From reading the code:

1. **Two paths make work items.**
   - *The signal intake* (`vibesoar_worker.signals`, KN-013) stores every item as a `Signal` and hands it to `detection.signals.SignalCorrelator.correlate`. In order: the KN-013 suppression table, then correlation with an open incident, then escalation at `high` or above, else `new` (the triage list).
   - *The VS-020 poll* (`detection.service.DetectionService.ingest`) turns every alert of the detection provider, and every KNOTS Simple Detection alert, into an incident or attaches it. No suppression applies on this path today.
2. **A suppression table exists, as data in a release.** `suppressions.yaml` holds seven rules (denied perimeter traffic, EICAR, threats the product removed itself, mails blocked before delivery, Entra risk "none", DLP monitoring mode, informational Sentinel rules). Its floors are code (`Suppression._bounded`, and again per signal): every rule names its severities, never `high` or `critical`; a `false_positive` rule names sources and kinds and covers `informational` and `low` only; reported mails are never closed. A suppressed signal keeps its row with disposition `suppressed` or `false_positive`, but **which rule matched is not stored** (`CorrelationResult.rule_id` is returned and dropped).
3. **ADR 0017 planned this domain.** Section 7: `detection`, "routing and suppressions", owner SOC lead, "a suppression never closes high or critical; reported mails are never auto-closed", CF-050.
4. **The pipeline is generic in its tables, not in its code.** `config_versions.domain` exists, but `ConfigDomainId` has only `rbac`, and the impact report (people gaining permissions), the shadow evaluation (authorization decisions) and the access suite are RBAC-specific.
5. **Time-bound records with a sweep exist.** Security exceptions (`SEC-EXC`, KN-016) are risk acceptances with an expiry, a reminder and a sweep that reopens what they covered. A suppression needs the same mechanics, but on a different subject (detections, not vulnerabilities).
6. **Canaries must always get their item** (LV-013, LR-4), and test data never mixes with real data.
7. **Playbooks** (`vibesoar_contracts.playbooks`, VS-022) are YAML with literal params (`isolationType: Full`, `expirationDays: 90`). The action catalog sets risk classes and blast-radius limits. ADR 0018 CG10 already says content can only raise a risk class and lower a blast radius, and `approvals.yaml` adds an approval step over the limit (NFR-16).

## Decision

### S1 Two levels: guardrails are content, suppressions are records

| | Guardrails | Suppressions |
| --- | --- | --- |
| What | the limits: how wide, how long, what never, who approves when; plus the **standing** suppressions (today's seven rules) | one decision of the SOC: "this detection on these entities is noise until this date" |
| Class (ADR 0017 section 1) | versioned content, domain `detection` | operational data, through audited routes with their own four-eyes |
| Where | `config/detection/` in the content repository | the database (`suppressions`, migration S8) |
| Changed by | the ADR 0017 life cycle: commit, sync, TEST with a justification, shadow evaluation, impact, owner approval when wider, four-eyes promotion, bounded rollback, break-glass | an analyst in the UI, without a commit, approved by a second person (S5) |
| Takes effect | when every process has loaded the promoted version (at most 5 s) | at the last approval, within one poll of the worker's cache (at most 5 s) |
| Ends | a new version | expiry, end, review (S2, S4) |

This is what the user asked for. It is easy for the analyst: one dialog in the ticket or signal view, live in minutes. It is compliant because what the analyst may do is reviewed and approved content, and every suppression has an owner, a reason, a ticket, an approver, an expiry and its evidence.

**The domain `detection`, version 1:**

```
config/detection/
  guardrails.yaml      limits for the SOC's suppressions (S3)
  standing.yaml        today's suppressions.yaml, the same rules and values
  tests/*.yaml         the domain's suite: proposed suppressions and signals, expected outcome
```

- **Schema, compiler, guardrails and suite** follow `rbac` exactly: a strict schema (unknown keys refused, safe loader, no anchors, aliases or tags, at most 256 KiB), a compiler to a frozen typed value `DetectionPolicy` (`guardrails`, `standing`), a guardrail sweep in code, and a suite in content. Their home is `vibesoar_policy.config.detection`, next to the RBAC compiler.
- **The owner** approves a version whose impact is wider: anything that lets more be hidden. Examples: a longer maximum expiry, a wider width for a role, fewer approval steps, a new or wider standing rule. The owner is the team `soc-leads`, approving role `soc_lead` (Q1, decided), a deployment setting per domain (`VIBESOAR_CONFIG_DETECTION_OWNER_GROUP`, default `soc-leads`), never content. A narrowing needs only the two platform admins of ADR 0017.
- **The impact report** of a `detection` version has three parts:
  - the structural diff of the compiled guardrails and standing rules (`wider`, `narrower`, `both`);
  - for standing rules, a replay over the stored signals of the last 30 days: counts of `newly_suppressed` and `newly_visible` per source, kind and severity;
  - the **active suppressions the candidate would put outside its guardrails**, by id and reason code.
- **The shadow evaluation** computes the candidate's standing disposition for every PROD signal and counts `same`, `newly_suppressed` and `newly_visible` (counts only, as for RBAC). The ADR 0017 minimum applies (24 h and 1000 decisions). An emergency narrowing skips it.
- **A promoted narrowing suspends what no longer fits.** At activation, every active suppression outside the new guardrails becomes `suspended` (reason `guardrails_changed`), so a narrowing takes effect at once. The SOC lead resumes a suppression only if it fits the new guardrails (S4). Nothing is widened by a promotion: a suppression keeps the scope and expiry it was approved with.
- **Requests in flight** are decided by the stricter of the guardrails in force at the request and the guardrails in force now, as ADR 0017 does for approvals in flight.
- **Fail visible.** If no `detection` version can be loaded, the API refuses to create, approve or renew suppressions (`guardrails_unavailable`), and the worker applies **no** operational suppression: signals flow as if none existed. The standing rules keep the last loaded version, because the same G16 rule as RBAC applies: an unloadable version is never loaded, and `/readyz` warns.
- **The pipeline's code** becomes generic through one seam, a `DomainSpec` per domain (compile, sweep, suite, impact, shadow), registered by domain id. FT-040 (`sla`) runs in the same wave and needs the same seam (see S8).

**Routing** (`routing.yaml`) stays in the worker for now. It is the other half of ADR 0017's `detection` domain, and it joins as a later document of the same domain. Nobody asked for it in this run, and moving it would change queue ownership in the same step.

### S2 A suppression: fields, scope, outcome, expiry

**Fields.** One record, with an append-only history of revisions (S8):

| Field | Meaning |
| --- | --- |
| `id` | `SUP-<n>`, from a sequence. Not a ticket: no ticket type, queue or workflow |
| `revision` | 1 at creation, +1 per renewal. Approvals bind to the revision and its scope hash |
| `state` | `requested`, `active`, `suspended`, `expired`, `ended`, `rejected`, `withdrawn`, `lapsed` |
| `ticketId` | **the creating ticket**: an incident, threat hunt or problem the creator may update (`ticket.update`, scope `work`). It is the suppression's home: its activity feed, its classification, its retention, its readers |
| `createdBy`, `createdAt` | the creator |
| `reason` | plain text, 20 to 500 characters, trimmed, no control characters. Rendered as text, never as HTML, never logged, never in a notification |
| `scope` | below |
| `outcome` | `suppress` or `downgrade` |
| `startsAt`, `expiresAt` | `startsAt` defaults to the activation; `expiresAt` is required (S3) |
| `renewals` | the count so far |
| `preview` | the 30-day preview the approvers saw: counts per day and disposition, and its hash |
| `guardrailsVersion` | `detection:<n>` in force at the request, and at each approval |
| `classification` | the creating ticket's, at least `confidential` |
| `reviewReason`, `endedBy`, `endReason` | when suspended or ended |

**The scope language is small and closed.** No free regex, no query language, no condition over raw payload fields:

```yaml
scope:
  sourceId: fortianalyzer # one connector, required
  kinds: [alert] # alert and event only (SG2)
  severities: [medium] # required, at most the guardrail's ceiling (SG1)
  detection: # at least one key; every key given must match
    category: network-anomaly # exact
    titlePrefix: tcp_port_scan # case-insensitive prefix, at least 8 characters
    # ruleId: vs-builtin-0002   # exact; title: exact, case-insensitive
  entities: [ip:198.51.100.110, device:prt-zh-01] # matches if the signal names one of them
  # service: AA-1580            # instead of entities: the hosts of one inventory service
  # neither entities nor service: every entity (width source_rule, S3)
```

- The detection keys are the fields every signal and alert already carries after normalisation: `category`, `title` and the rule id of KNOTS Simple Detection. Titles are compared after `detection.text.plain_text`, as the intake cleans them.
- Entities are canonical ids (`<kind>:<key>`, the known kinds), resolved through `entity_aliases` at creation and compared after the same read-only resolution the correlator does (`_canonical`).
- `service` is the one attribute match: the hosts of one inventory service (`AA-<n>`, read from the inventory at match time), so "the print servers" needs no host list. It is governed data, not a free attribute: every service has an owner, a tier and a classification.
- **Width** is derived, never chosen: `entities` (1 to `maxEntities` named entities), `service`, `source_rule` (no entity: everything of this detection from this source).

**Why no regex, and why not Splunk's search filter.** A pattern over raw events cannot be reviewed by the approver ("what else does this match?"), cannot be bounded by a guardrail, and costs CPU on every signal (ReDoS). The Sigma runner already refuses regular expressions for the same reasons. The closed keys above cover the cases of Defender's tuning conditions (source, title or type, evidence entity) and the noise in the demo world. A bank that needs a payload condition tunes the product itself, or adds a standing rule through the content life cycle.

**Where matching sits.** One pure function, `vibesoar_policy.suppressions.match(signal, active, guardrails, now)`, is called from both paths:

- **Signal intake** (`SignalCorrelator.correlate`): first the standing rules (unchanged), then operational suppressions, then correlation.
- **VS-020 poll** (`DetectionService.ingest`), after the duplicate check: the open-case rule (SG4) first, then operational suppressions, then routing. The standing rules still do not apply on this path. Version 1 keeps that (S7).

The active set is a per-process cache, refreshed when `suppressions.revision_seq` moves (checked at most every 5 s), indexed by source. A signal is compared with at most `maxActivePerSource` suppressions, in microseconds, and expiry is checked against the transaction's clock, never against the cache's age.

**The match outcome:**

| Outcome | Signal path | VS-020 path | SLA, notifications, activity |
| --- | --- | --- | --- |
| `suppress` ("close as suppressed") | disposition `suppressed`, `suppressionId` set; joins nothing, opens nothing | no incident; the alert is stored as a `suppressed` signal with `suppressionId` (the path stores its alerts as signals already) | no ticket, so no clock and no notification. The creating ticket gets the daily match note (S4) |
| `downgrade` ("lower priority") | no effect on a signal that opens nothing (recorded); an escalation it opens is created at `low` | the incident is created at `low` instead of the routed priority | the `low` SLA policy applies from creation, notifications as for `low`. `ticket.created` carries `suppressionId` and `priorityBefore`, so its one activity entry reads "… priority lowered from medium to low by SUP-12" |
| a signal that would join an open incident (SG4) | joins as today | attaches as today | `detection.alert_attached` carries `suppressionId`: "would have been suppressed by SUP-12; joined because the case is open" |
| a canary signal (SG3) | gets its item as today | — | the match is recorded as `canary_not_suppressed` |

Every case writes one match row (S4).

**Expiry and renewal:**

- `expiresAt` is required and at most `maxDays` after the activation. `maxDays` comes from the creator's role (S3), and the code ceiling is 90 days (SG5).
- Expiry is exact: matching compares `expiresAt` with the clock. The sweep `vibesoar.suppressions.sweep` (every minute) moves the record to `expired`, and three days before that it notes the creating ticket and notifies the creator.
- **Renewal** is a new revision with a fresh preview and the same approvals as a creation, under the guardrails in force now. It is possible only within `renewal.windowDays` before expiry, or from `suspended` after a review. The new expiry counts from now.
- After `maxRenewals` renewals (demo: 2, so at most 90 days in all), a further renewal is refused (`renewals_exhausted`). Permanent noise is tuned at the product, or becomes a standing rule through the content life cycle, with its diff, shadow evaluation and owner approval.
- A request not decided within `requestLapseHours` (72) becomes `lapsed`.

### S3 The guardrails

**In code**, the floors no document can lower. Each refusal has a reason code. They are checked at creation, at every approval and renewal, and **again per signal at match time**, so an existing suppression cannot match a signal it was never allowed to hide:

| Id | Guardrail | Reason code | Why |
| --- | --- | --- | --- |
| SG1 | Never a `high` or `critical` signal, checked on the signal's own severity at match time; a scope names its severities, at most `medium` | `severity_not_suppressible` | A severe detection always reaches a person (ADR 0017 section 7) |
| SG2 | Never a reported mail or a portal report, never the sources `report-phishing`, `portal` or `dlp-gateway` | `kind_not_suppressible`, `source_not_suppressible` | The sender controls a mail's SPF, DKIM and DMARC (KN-013); staff reports and DLP hits point at people (the sensitive sources of `signal_stats`) |
| SG3 | Never a canary (`testing`) signal | — (recorded as `canary_not_suppressed`) | A canary always gets its item, or it proves nothing (LV-013) |
| SG4 | Never a signal that would join an open incident | — (recorded as `joined_open_case`) | Evidence of a running case is never hidden |
| SG5 | An expiry is required, at most 90 days after activation | `expiry_missing`, `expiry_too_long` | Every suppression ends by itself |
| SG6 | Never a `cid` signal | `classification_not_suppressible` | Client data incidents have reporting clocks (NFR-07, NFR-13) |
| SG7 | Never an entity of a tier-0 service, nor a `service` scope on a tier-0 service | `tier0_scope` | The crown jewels are where an attacker goes. Noise there is tuned at the product or as a standing rule, with owner approval |
| SG8 | Never the creator's own user entity, or a scope naming the approver's user entity | `self_scope` | Nobody hides alerts about themselves or approves hiding their own |
| SG9 | Four-eyes: the creator never approves; one person fills at most one step; compared by user id; `platform_admin`, `auditor` and `employee` never create or approve | `approver_is_creator`, `approver_already_approved`, `approver_lacks_role` | NFR-05, ADR 0017 G4, G6, G7 |
| SG10 | Width `source_rule`, and any scope naming a `user:` entity, always needs the SOC lead step | `soc_lead_required` | The widest scope, and suppressing alerts about a named person, are the two ways to hide an insider |
| SG11 | The closed scope language of S2 | `scope_invalid` | Reviewable, boundable, no ReDoS |
| SG12 | A creating ticket the creator may update, of type incident, threat hunt or problem, in a team of capability `detection` or `ueba` | `creating_ticket_invalid` | The suppression has a home, an owner and a classification |
| SG13 | Ceilings for the content values: `maxDays` 90, `maxActive` 1000, `maxActivePerSource` 100, `lookbackDays` at least 7, `volumeReviewPerDay` at most 50,000 | sweep refusals of the document | A document cannot switch the limits off |

**In content**, `config/detection/guardrails.yaml`, version 1 with the demo values. The domain is new and no suppression exists yet, so these values change no outcome (S7):

```yaml
# Guardrails for the SOC's suppressions, domain detection, schema 1 (ADR 0025).
# Floors in code (SG1 to SG13): never high or critical, never a reported mail, a portal
# report, a DLP hit or a cid signal, never a tier-0 entity, never longer than 90 days.
schemaVersion: 1
suppressions:
  severities: [informational, low, medium]
  outcomes:
    suppress: [informational, low, medium]
    downgrade: [medium] # medium becomes low; nothing else has a lower priority to go to
  expiry:
    maxDays: 30
    renewal: { windowDays: 7, maxRenewals: 2 }
  widths: # the widest scope each role may request; missing means the role cannot create
    analyst_l1: { width: entities, maxEntities: 5, maxDays: 7 }
    analyst_l2: { width: service, maxEntities: 20, maxDays: 30 }
    incident_responder: { width: service, maxEntities: 20, maxDays: 30 }
    soc_lead: { width: source_rule, maxEntities: 20, maxDays: 30 }
  approvals:
    peer: [analyst_l2, soc_lead] # always one, in a detection team (Q2: an L2 or a SOC lead)
    socLead: # a second step by a SOC lead when any of these holds (SG10 adds to it)
      widthAtLeast: service
      daysAbove: 7
      serviceTiers: [tier1]
      previewAbovePerDay: 500
  limits:
    maxActive: 200
    maxActivePerSource: 25
    requestLapseHours: 72
    volumeReviewPerDay: 5000 # more matches a day suspends it for review (S4)
  review:
    lookbackDays: 30
```

Each content guardrail refuses with its own reason code: `severity_not_allowed`, `outcome_not_allowed`, `expiry_too_long`, `scope_too_wide_for_role`, `too_many_entities`, `role_cannot_create`, `too_many_active`, `too_many_active_for_source`, `renewal_too_early`, `renewals_exhausted`, `guardrails_unavailable`. The UI shows the reason in the bank's words, from the i18n catalog.

The guardrail sweep also refuses documents that would make no sense: a width for a role without business data (`width_for_non_business_role`), a `peer` list without a business role, a value above a ceiling of SG13, or a standing rule that breaks today's floors (`standing_high_or_critical`, `standing_without_severities`, `standing_false_positive_too_wide`, `standing_reported_mail`).

### S4 Never silent

**Stored per match.** One row in `suppression_matches` (append-only, a trigger as for the outbox):

- the suppression and revision;
- the signal (nullable: the signal may be purged after 90 days, and the row stays);
- the source, external id, kind, severity, observed and matched times, entity ids and classification;
- the outcome (`suppressed`, `downgraded`, `joined_open_case`, `canary_not_suppressed`) and the work item for the last three.

The signal row itself carries `suppressionId`. The match rows are kept as long as the creating ticket, because they are its evidence. Row level security follows the creating ticket, capped by each row's classification, as for linked signals.

**No audit record per match, but every match is in the hash chain.** A noisy rule can match thousands of signals a day, so one audit record each would bury the audit trail. Instead:

- once a day per suppression with matches, the sweep writes one `suppression.matches_noted` event: the count per outcome, the first and last match, and the SHA-256 of the day's sorted match ids;
- that event becomes **one audit record**, which chains the day's matches into the audit hash chain (tamper-evident, NFR-06), and **one system note** on the creating ticket ("SUP-12 suppressed 41 signals on 2026-11-20").

Counts per day are kept in `suppression_match_days`. The metric `knots_suppression_matches_total{source,outcome}` counts them for operations, without suppression ids, so its cardinality stays bounded.

**Where the analyst sees it:**

- **On the creating ticket:** a "Suppressions" panel with each suppression's scope, state, approvals, expiry, the matches per day and the newest matches (only the ones the reader may read). Plus the activity notes of S5.
- **In the signal view:** a suppressed signal shows "Suppressed by SUP-12 until 2026-11-27", with a link to the suppression. `GET /signals` gains the filter `suppressionId`.
- **On an incident:** a context section "Suppressed signals on these entities, last 30 days", per suppression with counts and a link. This is the place where a hidden signal becomes relevant.
- **In the SOC lead's inbox** (the existing approvals inbox, subject `suppression`): requests to approve, renewals, reviews.
- **In the source statistics** (`getSourceStats`): unchanged figures. Operational suppressions are counted in `suppressed`, as KN-013 suppressions are.

**The review trigger.** A suppression is suspended for review (`suspended`, `review_required`) when any of these happens:

1. **A later true positive:** a `high` or `critical` signal, or an incident of priority `high` or `critical` (at creation, or raised to it later), names an entity that is in one of the suppression's matches within `lookbackDays`. It also triggers when the entity is in the suppression's own `entities`, or a host of its `service`.
2. **An analyst flags a match** as relevant ("this one matters").
3. **Volume:** more than `volumeReviewPerDay` matches in a day. Either the scope is too wide, or something is using the noisy channel.

The trigger writes one `suppression.review_required` event (an audit record, and a system note on the creating ticket), and a system note on the incident that triggered it: "3 signals on device:prt-zh-01 were suppressed by SUP-12 in the 7 days before; see them". It also notifies the SOC leads (in-app, ids only). The trigger **suspends at once** (Q3, decided): the suppression becomes `suspended` with `reviewReason` `review_required` before the trigger's transaction commits, so it stops hiding while a person looks.

A SOC lead who is not the creator then resumes the suppression (only within the guardrails in force, expiry unchanged), or ends it, always with a note. One incident triggers a suppression's review once.

**Kill switch.** A SOC lead can suspend all active suppressions in one call (`POST /suppressions/suspend-all`, with a reason), for example at the start of a major incident. It writes one event per suppression, on each creating ticket. For a deployment, `VIBESOAR_SUPPRESSIONS_ENABLED=false` makes matching a no-op: fail visible, with a warning on `/readyz` and `knots_suppressions_enabled 0`.

### S5 Segregation of duties, audit records and activity entries

**Who does what.** New RBAC actions (code vocabulary; the rows go in the `rbac` baseline):

| Action | Roles and scope | Notes |
| --- | --- | --- |
| `suppression.read` | readers of the creating ticket (`ticket.read`); `soc_lead`, `auditor`: `global` | matches capped by clearance; `platform_admin` none (G6) |
| `suppression.create` | `analyst_l1`, `analyst_l2`, `incident_responder`, `soc_lead`: `work` on the creating ticket, in a `detection` or `ueba` team | the width comes from `guardrails.yaml` (S3) |
| `suppression.approve` | `analyst_l2`, `soc_lead`: `approval` | the peer step; the SOC lead step needs `soc_lead` (Q2: never more approvers than these) |
| `suppression.renew` | as create, on the suppression's creating ticket | approved like a creation |
| `suppression.end` | the creator, `soc_lead` | with a reason |
| `suppression.review` | `soc_lead`, not the creator | resume or end a suspended suppression; suspend all |
| `suppression.flag_match` | readers of the match with `signal.read` | starts a review |
| `suppression.evidence_read` | `auditor`, `soc_lead` | the evidence report |

**Four-eyes (NFR-05).**

- Every suppression needs **at least one approver other than the creator** before it takes effect: the peer step, by an L2 or a SOC lead of a detection team (Q2). An incident responder may create within its width, but never approves a suppression.
- The **SOC lead step** is added when the guardrails say so (S3, SG10). With it, two people other than the creator decide, one step each.
- A creator who is a SOC lead needs a peer, and, where the SOC lead step applies, another SOC lead.
- Rejection by anyone ends the request. Approvals bind to the revision's scope hash and the preview hash, so they cannot be replayed onto another scope (ADR 0017 CF-T15).
- `approvals` gains the subject type `suppression`. The approval records `guardrailsVersion`.
- Nothing takes effect before its approval, not even the narrowest scope (Q2, decided): no "hidden first, confirmed later".

**One audit record and one activity entry per action.** Every mutating step writes exactly one outbox event, aggregate `suppression`, with the activity consumer's keys and `ticketId` = the creating ticket. So each step makes one audit record and one system note on the creating ticket. Payloads hold ids, counts, states, dates, the width and the reason codes, never the reason text or entity display names. The ids are in the scope, which the ticket's readers may see.

| Event | Actor | Note on the creating ticket |
| --- | --- | --- |
| `suppression.requested` | creator | A. Vogel requested suppression SUP-12 (FortiAnalyzer, 2 entities, 7 days) |
| `suppression.approved` | approver | R. Keller approved SUP-12 (step 1 of 1); active until 2026-11-27 |
| `suppression.rejected`, `.withdrawn`, `.lapsed` | approver, creator, KNOTS | … |
| `suppression.renewal_requested`, `.renewed` | creator, approver | … renewed SUP-12 until … (renewal 1 of 2) |
| `suppression.expired` | KNOTS | SUP-12 expired; 168 signals suppressed in 7 days |
| `suppression.ended` | creator or SOC lead | … |
| `suppression.review_required` | KNOTS or the flagging analyst | SUP-12 suspended for review: a high alert on device:prt-zh-01 (SEC-INC-…) |
| `suppression.resumed` | SOC lead | … |
| `suppression.suspended` | KNOTS (guardrails changed) or SOC lead (suspend all) | … |
| `suppression.matches_noted` | KNOTS | daily, S4 |

The effect of a match on a work item travels on that item's own event, `ticket.created` or `detection.alert_attached`, which gains `suppressionId`. It is never a second event, so the incident still gets exactly one entry for its creation. A preview is a read, and writes nothing. Reading the evidence report writes `suppression.evidence_read`, one audit record and no activity entry, since it has no single ticket.

**The domain's own life cycle** writes ADR 0017's `config.*` events, one audit record each and no activity entry (BD-001).

**Rate limits** (NFR-11): create, renew and approve share the mutating limit per user; preview is limited separately, because it scans 30 days of signals (at most 50,000 rows, counts only, with up to 50 signal ids the caller may read).

### S6 Playbook configuration (for FT-031)

The same two layers, applied to playbooks: the playbook declares what may be configured and within which bounds; the values are versioned content; code keeps the ceilings.

```
code ceilings  ⊇  the playbook's declared bounds  ⊇  the configured values
(action kind: risk floor, blast-radius ceiling (CG10); approvals.yaml floors (G4); NFR-16)
```

**The playbook declares its configuration** in its own file, next to its steps, so the schema is reviewed with the playbook:

```yaml
id: credential-stealer-response
version: 2
configuration:
  schema: # a closed JSON Schema subset (draft 2020-12)
    type: object
    additionalProperties: false
    required: [isolationType, iocExpirationDays, furtherDevicesLimit, approvalFromRisk]
    properties:
      isolationType: { enum: [Full, Selective] }
      iocExpirationDays: { type: integer, minimum: 1, maximum: 180 }
      furtherDevicesLimit: { type: integer, minimum: 1, maximum: 5 } # blast radius
      approvalFromRisk: { enum: [medium, high, critical] } # a human gate from this risk on
      excludedServiceTiers: { type: array, items: { enum: [tier0, tier1] }, maxItems: 2 }
steps:
  - id: isolate-device
    type: action
    actionId: endpoint.isolate
    params: { deviceIds: ["{{ inputs.deviceId }}"], isolationType: "{{ config.isolationType }}" }
```

- **The schema subset:**
  - `type`: `object`, `string`, `integer`, `boolean` and `array`;
  - `enum`, `minimum`, `maximum`, `maxItems`, `required`, `additionalProperties: false`;
  - `format: entity-id`.

  No `$ref`, no `pattern`, no remote schemas, nothing that runs. It is validated by a small validator in code, not by a general JSON Schema engine (NFR-10).
- **Three configuration keys have a meaning in code.** A key that touches a limit cannot be a free parameter:
  - `*Limit` keys used as a step's `blastRadius`: the step's limit is the smallest of the catalog limit, the action kind's ceiling and the configured value;
  - `approvalFromRisk`: adds a human gate before every action step at or above that risk class. It adds to the `approvals.yaml` steps, never replaces them;
  - `excludedServiceTiers`: refuses targets that are hosts of those inventory tiers.

  A playbook's bounds that exceed a code ceiling fail at load (`playbook_bounds_above_ceiling`).
- **Placeholders** gain `{{ config.<name> }}`, under the same rules as `{{ inputs.<name> }}`: declared, typed, nothing evaluated.

**The values are versioned content, domain `response`** (ADR 0017 CF-055):

```
config/response/playbooks/<playbook-id>.yaml   playbookId, playbookVersion, values
config/response/tests/*.yaml                   previews expected for synthetic tickets
```

- **Owner:** the same as `detection` (Q1). Owner approval is required when a version is wider: a higher limit, a higher `approvalFromRisk`, fewer excluded tiers, a longer IOC expiry.
- **Impact report:** per playbook, the preview of each suite case under PROD and under the candidate (steps, targets, limits, approvals). **Shadow:** none, because no playbook runs in TEST against PROD data. Instead the suite's previews are the evidence, and the gate waives the shadow check for `response` by rule.

**What blocks a run.** `start` and the automation runner refuse a run (no step starts) with one of these reasons:

- `playbook_config_missing`: no values for this playbook and version in the PROD `response` version;
- `playbook_config_invalid`: the values fail the schema (the schema path is named, never the value);
- `playbook_config_outside_bounds`: a value outside the playbook's bounds or a code ceiling;
- `playbook_config_version_mismatch`: the values were written for another playbook version;
- `response_config_unavailable`: the domain is not loaded (fail closed).

`preview` shows the configuration in force (the `response` version, its hash, the values), and refuses for the same reasons. `playbook.started` carries `responseVersion` and `configSha256`. A run keeps the configuration it started with, as it keeps its playbook version.

**Automation rules** stay operational: a SOC lead switches them on, with four-eyes (KN-014). A rule whose playbook cannot start records an automation run `refused` with the reason. A run is never partial.

**Version 1 of `response`** gives every shipped playbook the values that reproduce today's literals (`isolationType: Full`, `expirationDays: 90`, the catalog's blast-radius limits, no extra gate, no excluded tiers). The equivalence proof is the canonical JSON of every shipped playbook's preview on its test tickets, equal with the literal file and with the configured file, and `apps/worker/tests/playbooks` passing unchanged with `response` v1.

### S7 Version 1 changes nothing, and how that is proven

**What version 1 is:**

- **`standing.yaml`** is today's `suppressions.yaml`: the same seven rules, keys and values. The baseline copy lives in `vibesoar_policy/config/baseline/detection/`, and `config/detection/` is identical to it byte for byte (a test, as for `rbac`).
- **`guardrails.yaml`** holds the demo values of S3. They govern only suppressions that do not exist yet.
- **The database** starts with no suppression and no match. Migration S8 writes no row, and `signals.suppression_id` is null everywhere.
- **The VS-020 poll** still applies no standing rule (as today).

**The proof** has five parts, run in CI as `detection:config-equivalence`:

1. **Golden.** `compile(baseline/detection).standing` equals today's `default_suppressions()` as canonical JSON, byte for byte, written once as `packages/policy/tests/golden/detection-2026-11.json`, which stays forever.
2. **Both sources.** `apps/worker/tests/signal_intake` and `apps/worker/tests/detection` run twice: with the table from `suppressions.yaml` and with the compiled domain (an autouse fixture, `code` and `config`, as CF-011). No test is changed or weakened.
3. **The demo world, row for row.** The simulator story (`sec-inc-48213`), the 30-day backfill and one hour of every simulated source with a fixed seed run twice: without the matching step, and with it enabled and zero suppressions. The two runs must give equal `signals`, `signal_intake_counters`, `tickets` (priorities and SLA clocks included), `ticket_tags`, the outbox, entities, aliases and edges. It is the same harness as `test_bronze_equivalence.py`.
4. **The suite.** The domain's suite passes on version 1, and the guardrail sweep passes.
5. **Cut-over.** `suppressions.yaml` is deleted from the worker, and `default_suppressions()` returns the compiled baseline. The golden file is the record that the move changed nothing.

The first change the demo makes is operational, not content: the suppression of S9.

### S8 What step 2 needs: migration, contracts, policy (outline)

**Migration** (the next free number at start, `0036_suppressions.py` if nothing else took it):

- `suppressions`:
  - `id` (`SUP-<n>`, sequence `suppression_number_seq`), `revision`, `state`, `ticket_id`, `created_by`, `created_at`;
  - the scope columns (`source_id`, `kinds`, `severities`, `detection_category`, `detection_title`, `detection_title_prefix`, `detection_rule_id`, `entity_ids` jsonb, `service_id`, `width`), `outcome`, `reason`;
  - `starts_at`, `expires_at`, `renewals`, `classification`, `guardrails_version`, `review_reason`, `ended_by`, `ended_at`, `end_reason`.

  Constraints:
  - CHECK: `expires_at > starts_at` and at most 90 days apart (SG5, again in the database); severities never `high` or `critical` (SG1); at least one detection key; `entity_ids` or `service_id`, never both.
  - The state machine in a trigger. Forced RLS following the creating ticket. The revision sequence `revision_seq` for the caches.
- `suppression_revisions`: insert-only. Each revision's scope as canonical JSON with its SHA-256, the preview and its hash, who requested it, and when.
- `suppression_matches`: insert-only (trigger). Forced RLS following the creating ticket, capped by the row's classification. Indexes on (`suppression_id`, `matched_at`) and on GIN `entity_refs` for the review trigger and the incident's context section.
- `suppression_match_days`: (`suppression_id`, `day`) → counts, digest SHA-256, noted at.
- `signals`: gains `suppression_id` (nullable FK), with a CHECK that a signal with a suppression is `suppressed`, or `correlated` with a work item.
- `approvals`: the subject type `suppression`, with steps `peer` and `soc_lead`.
- The `config_versions` domain value `detection` (and later `response`).

**Contracts** (`packages/contracts`, a contract change, regenerating `openapi.json` and `packages/contracts-ts`):

- a new module `vibesoar_contracts.suppressions`:
  - `Suppression`, `SuppressionScope`, `SuppressionDetectionKey`, `SuppressionWidth`, `SuppressionOutcome`, `SuppressionState`;
  - `SuppressionCreate`, `SuppressionDecision`, `SuppressionRenew`, `SuppressionEnd`, `SuppressionReview`;
  - `SuppressionPreview` (query and answer), `SuppressionMatch`, `SuppressionMatchOutcome`;
  - `SuppressionRefusalReason` (every reason code of S3), `SuppressionEvidence`;
- routes in `vibesoar_contracts.routes`:
  - `previewSuppression`, `createSuppression`, `listSuppressions`, `getSuppression`, `listSuppressionMatches`;
  - `decideSuppression`, `renewSuppression`, `endSuppression`, `withdrawSuppression`, `reviewSuppression`, `suspendAllSuppressions`;
  - `flagSuppressionMatch`, `getSuppressionEvidence`;
- `ConfigDomainId.DETECTION` (`RESPONSE` comes with FT-031), `ApprovalSubjectType.SUPPRESSION`, the inbox subject;
- `Signal.suppressionId` and `SignalQuery.suppressionId`;
- the notification kinds `suppression_approval`, `suppression_expiry`, `suppression_review`;
- for FT-031, `vibesoar_contracts.playbooks`: `configuration`, the `config.` placeholder, `PlaybookPreview.configuration`, and the refusal reasons of S6.

**Policy** (`packages/policy`, a contract change):

- `vibesoar_policy.suppressions`: pure functions for `match`, `width_of`, `check_request` (each guardrail, with its reason code), `approval_requirement`, `may_decide` (four-eyes) and `review_due`;
- `vibesoar_policy.config.detection`: schema, compiler, guardrail sweep, suite runner, and the baseline documents;
- the RBAC vocabulary gains the `suppression.*` actions of S5. They go into the baseline `roles.yaml`, the demo copy `config/rbac/roles.yaml` and the golden policy snapshot, as NB-002 did. In a bank that already runs KNOTS, the same rows arrive as a config migration (`config.upgrade_proposed`), and the feature stays denied until two people promote them (ADR 0017 CF-T14).

**The configuration pipeline** (`apps/api/src/vibesoar_api/config/`, `config_runtime/`, the worker's `vibesoar_worker.config`):

- the `DomainSpec` seam of S1;
- the detection impact report and shadow counts;
- the loader for `detection` in the API and the worker.

FT-040 needs the same seam in the same wave. The orchestrator should give the seam to whichever of the two merges first, and the other rebases onto it.

**Settings:** `VIBESOAR_SUPPRESSIONS_ENABLED` (default `true`), `VIBESOAR_SUPPRESSIONS_CACHE_SECONDS` (5, bounded 1 to 30), `VIBESOAR_SUPPRESSIONS_PREVIEW_MAX_ROWS` (50,000).

**Step 2a as built (2026-11-13).** The domain (`vibesoar_policy.config.detection`, DET1 to DET4 for the document, the floors SG1 to SG13 in `vibesoar_policy.suppressions`), the records (migration `0042_suppressions`: `suppressions`, `suppression_revisions`, `suppression_matches`, `signals.suppression_id`, `suppression_counts()`), the matching in both paths and the version 1 proof. The owner of S1 is a setting per domain in the API's pipeline (`VIBESOAR_CONFIG_DETECTION_OWNER_GROUP`, approving role `soc_lead` in the gate). Left for step 2b, with the routes: the shadow evaluation and the 30-day replay of the impact report (the gate waives the shadow with its reason until then), the active suppressions a candidate would put outside its guardrails, `suppression_match_days` and the daily digest, the approvals subject `suppression`, the RBAC actions `suppression.*`, the sweep, the review trigger, the kill switch and the readiness warning.

**Step 2b as built (2026-11-14).** The routes of S8 (`vibesoar_api.suppressions`) with the rate limits of S5; the approvals subject `suppression` (one row per decision, subject `SUP-<n>:<revision>`, step 1 `peer`, 2 `soc_lead`, written when a person decides), the inbox items and the notification kinds; the `suppression.*` RBAC rows (`suppression.approve` for `analyst_l2` and `soc_lead` only: `incident_responder` now extends `analyst_l1` with `analyst_l2`'s other rows, so the compiled tables changed by the new rows only); migration `0044` (`pending_revision`, the reminder's expiry, the last review, the steps and roles of each revision, `suppression_match_days`, `suppression_reviews`). The sweep runs in the worker (`vibesoar_worker.suppressions`, every minute): lapse, expiry, the reminder, the suspension of what a narrowing no longer allows, the daily digest, the volume and true-positive reviews, and the shadow evaluation. The review trigger suspends at once in the detection paths (`detection.store`, the transaction that opens or joins a `high` incident) and for a flagged match; an incident a person raises to `high` in the API is caught by the sweep within a minute. A renewal from `suspended` needs the SOC lead step, as a review would. The shadow evaluation replaced the gate's waiver: the counts of the standing rules over the stored signals go to the running window (`newly_visible` as `newlyAllowed`, `newly_suppressed` as `newlyDenied`). The stored signals carry no category or rule id: the preview compares a scope that names one as if it matched (an upper bound, shown as `uncheckedKeys`), and the replay and the shadow cannot match a standing rule that names categories (the structural diff still lists every change of such a rule). Left for step 2c: the UI, the S9 demo data and the e2e spec.

### S9 The demo

**Within the guardrails: the print server's printer discovery.** `PRT-ZH-01` (`198.51.100.110`, Print Services `AA-1580`, tier 3) sweeps the client network every hour to find printers. FortiAnalyzer reports each sweep as `tcp_port_scan` (anomaly, medium). The analysts triage it by hand every time.

1. A. Vogel (`analyst_l1`, SOC L1) opens one of these signals and clicks **Suppress similar**. KNOTS fills in the scope: source `fortianalyzer`, kind `alert`, severity `medium`, category `network-anomaly`, title prefix `tcp_port_scan`, entities `ip:198.51.100.110` and `device:prt-zh-01`. She creates the problem ticket `SEC-PRB-…`, "Printer discovery of PRT-ZH-01 reported as a port scan", as its home.
2. The preview shows the last 30 days: 168 signals, one an hour, all `new`, none joined a case. Within L1's width: 2 named entities, medium, 7 days, outcome `suppress`.
3. R. Keller (`analyst_l2`) approves the peer step from the inbox. The suppression is active within seconds. The next sweep is `suppressed` with "SUP-1 until …". The problem ticket gets the daily note "SUP-1 suppressed 24 signals".
4. *Optional:* A. Vogel asks for 30 days instead. That is above L1's `maxDays` (`scope_too_wide_for_role`). R. Keller can request it instead, but 30 days is above 7: another L2 analyst fills the peer step, and K. Zimmermann (`soc_lead`) approves the SOC lead step. Two people other than the creator, never more.
5. *Optional, the review:* a `high` alert on `device:prt-zh-01` arrives. It is never suppressed (SG1) and opens an incident. SUP-1 is suspended for review, and the incident shows "24 signals on device:prt-zh-01 were suppressed by SUP-1". K. Zimmermann resumes or ends it.

**Refused by the guardrails: the domain controller.** Sentinel's "Privileged account used outside the change window" fires on `DC-ZH-01` whenever an emergency change misses its link in the change tool. That is the false positive of `SEC-INC-48050`. A. Vogel clicks **Suppress similar** in that ticket. KNOTS refuses with `tier0_scope`: `DC-ZH-01` belongs to Identity and Directory Services (`AA-1250`, tier 0). The dialog explains that this noise is tuned at the source, or proposed as a standing rule in `config/detection/`, which needs the owner's approval. The button on `SEC-INC-48213`'s credential stealer alert (`high`) is disabled with `severity_not_suppressible`, as a test shows.

Both need demo data that the world has only in part:

- recurring `tcp_port_scan` signals from `198.51.100.110` (a mock-source pattern of FortiAnalyzer);
- a Sentinel signal of that rule on `dc-zh-01`.

Step 2 adds them to the mock sources or as a scenario. FT-090 writes the steps into `docs/demo-script.md` ("e2e change needed").

## Consequences

- The SOC can suppress noise in minutes, from the alert, across every source KNOTS reads, which neither Defender's tuning nor Splunk's suppressions do alone. Every suppression has a home ticket, a reason, a second person, an expiry and a searchable trail of what it hid.
- What the SOC may suppress is reviewed content, with ADR 0017's whole life cycle. A narrowing takes effect at once, and also stops what no longer fits.
- Nothing can hide a `high` or `critical` signal, a reported mail, a staff report, a DLP hit, a `cid` signal, a canary, evidence of an open case, or anything on a tier-0 system. These limits are code, checked again on every signal.
- A hidden signal that turns out to matter brings its suppression to a SOC lead's attention by itself.
- The audit trail grows by one record per action and one per suppression and day, not per match, and every match is still in the hash chain through the daily digest.
- KN-013's table gets the same life cycle as the RBAC rules, and the suppressing rule is stored on the signal from now on.
- Playbooks get a configuration that a bank can tune without a release, within bounds the playbook declares and ceilings in code. A playbook without a valid configuration does not start.
- Costs:
  - one pure check per signal against at most 25 suppressions of its source;
  - one cache check every 5 s;
  - one match row per match;
  - the 30-day preview's scan, bounded;
  - a domain seam in the configuration pipeline that `sla` also needs.
- Step 2 is large. Splitting it is recommended:
  - **2a**: the domain, the matching in both paths, the migration and the version 1 proof;
  - **2b**: the API, approvals and inbox, the sweep, the review trigger, the evidence report and the UI.

## Decisions of the user (2026-11-13)

- **Q1, owner: yes.** The team `soc-leads`, approving role `soc_lead`, owns the `detection` guardrails, and the `response` values for FT-031. It is a deployment setting per domain, never content.
- **Q2, four-eyes: yes.** Every suppression has its second person before it takes effect; nothing is "hidden first, confirmed later". In the user's words: "a SOC L2 analyst and a SOC lead is enough". So the `peer` list is `analyst_l2` and `soc_lead` only, `suppression.approve` is granted to those two roles only, the SOC lead step stays where the guardrails require it, and there are never more approvers than those. An `incident_responder` may still create within its width.
- **Q3, the review trigger: suspend at once** (the recommendation). When a trigger fires, the suppression becomes `suspended` (`review_required`) immediately; a SOC lead other than the creator resumes it (within the guardrails in force, expiry unchanged) or ends it, always with a note. Built in step 2b; the records of step 2a already carry the state and the reason.
- **Q4, the KN-013 standing rules: they move** into `config/detection/standing.yaml` in step 2a, with version 1 equal to today's rules (the equivalence of S7).

## Open questions as they were put to the user

1. **Q1 Who owns the `detection` guardrails (and the `response` playbook values)?** The owner approves every version that lets more be hidden.
   - Recommendation: the team **`soc-leads`**, approving role `soc_lead`, not the author, a contributor or the deployer. That is the user's "guardrails the owners set", and the SOC lead is ADR 0017's planned owner.
   - The alternative: the CISO office (`VIBESOAR_CONFIG_OWNER_GROUP`, as for RBAC), for a bank that wants the SOC not to loosen its own limits.
   - Either way: a deployment setting per domain, never content (ADR 0017 G17).
2. **Q2 May the narrowest suppression take effect before its approval?** For example: one entity, `low` at most, 24 hours, with the peer confirming within one working day or it lapses.
   - Recommendation: **no**, every suppression has its second person before it takes effect. The peer step is light (any L2 or SOC lead, from the inbox), and "hidden first, confirmed later" is the pattern internal audit questions first.
3. **Q3 What a review trigger does.**
   - Recommendation: **suspend at once**, then a SOC lead resumes or ends it. A suppression that may have hidden part of an attack should stop hiding while a person looks. The cost is noise until the review.
   - The alternative: keep it running and only flag it.
4. **Q4 Do the KN-013 standing rules move into `config/detection/` in step 2?**
   - Recommendation: **yes**. They hide signals today without any life cycle, and the "renewals exhausted, make it permanent" path of S2 needs a reviewed home for permanent tuning.
   - The alternative: keep them in the worker until a later issue, and step 2 covers only the guardrails of operational suppressions.

## Alternatives

- **Each suppression as a commit in versioned content.** Every suppression would get the full life cycle, but a shadow day and two platform admins for "the printer is noisy" means the SOC keeps triaging by hand, or tunes the product instead. Rejected for S1's two levels.
- **Rows in the database with limits in environment settings.** Easy, but the limits would not be versioned, reviewed or owned, and a bank could not show who decided that L1 may suppress for 7 days. Rejected.
- **A ticket type `SEC-SUP` per suppression,** like the security exception `SEC-EXC`. It would reuse the request workflow, but adds a ticket per suppression to the queues, changes the binding ticket types and workflows, and still needs a second ticket for the reason. Rejected: the creating ticket is the home, and the approvals table is the workflow.
- **A query language or regular expressions in the scope** (Splunk's search filter, Defender's 200 conditions with wildcards). More expressive, but not reviewable, not boundable by a guardrail, and costly on every signal. Rejected (S2). Payload conditions belong in a product's tuning or a standing rule.
- **Tune only in the products.** Always allowed, and right for permanent noise. But it covers one product at a time, leaves no trail in KNOTS, and has no expiry in Defender. KNOTS suppressions cover the SOC's own short-lived decisions across sources.
- **Drop suppressed signals** (no row, only a counter). Cheaper, but a hidden signal could never be found again for the review trigger or for internal audit. Rejected: never silent.
- **An audit record per match.** The strictest option, but it multiplies the audit volume by the noise, which is what is being suppressed. Rejected for the daily digest, which chains every match id into the audit trail.
- **Learned suppressions** (KNOTS proposes suppressions from false-positive closures). Useful later as a suggestion in the dialog, always through the same request and approval. Not in this run.
