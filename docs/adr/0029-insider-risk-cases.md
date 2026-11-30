# ADR 0029: Insider risk cases: need-to-know, pseudonymised subjects, legal hold, trigger guardrail

- Status: Accepted (2026-11-16). Drafted 2026-11-15 for the ANALYST run (`ANALYST_BACKLOG.md` AN-020 to AN-026); the user decided Q1 to Q8 on 2026-11-16 (table at the end), a legal check of the UEBA question was done the same day (Context), and the user accepted the ADR the same day (AN-001).
- Builds on: NFR-04, NFR-05, NFR-06, NFR-07, NFR-08, NFR-12; ADR 0017 (configuration as versioned content; C14, the `hr` need-to-know topic for `insider-risk`); ADR 0009 (ticket ID prefixes); ADR 0025 (a guardrail ADR: floors in code, limits in content); ADR 0028 (the approval step scope `group` and the group-bound `approver` guard, shared; the DPO teams); the Insider Risk team (`packages/policy/src/vibesoar_policy/config/baseline/rbac/attributes.yaml`, `insider-risk`, capability `ueba`); KNOTS Simple UEBA (`apps/worker/src/vibesoar_worker/ueba/`) and the risk page API (`apps/api/src/vibesoar_api/ueba_risk/`, FT-020); the DLP story `SEC-INC-48198`.
- Changes: adds a ticket type (`insider_case`, prefix `SEC-ITP`), a workflow, a need-to-know topic, a read level for case stubs, legal holds for every ticket, and a configuration domain (`insider`, owned by the DPO team `dpo-ch`). Decision Q6 changes where `openUserRiskCase` routes. Nothing else changes until a case is opened.

> **Decision support, not legal advice.** The legal statements below are the drafter's reading of the cited texts. The bank's Legal, its DPO and, under SECO's guidance, the employee representatives decide how the bank applies them. Every shipped threshold is `validated: false`.

## Context

The user asked (2026-11-15) for insider-threat cases (InTP) with these properties:
- **A case type with strict need-to-know.** The SOC sees that a case exists, not who it is about.
- **A pseudonymised subject**, revealed only by four-eyes, with HR and Legal as named roles.
- **Legal hold** on the evidence.
- **A guardrail for Swiss employee law.** A case opens only from a specific trigger, never from blanket UEBA watching, and it records the trigger.

### What the law says

**ArGV 3 Art. 26** (Ordinance 3 to the Employment Act, SR 822.113). There is no English text, so the translation is ours.
- Para. 1: "Überwachungs- und Kontrollsysteme, die das Verhalten der Arbeitnehmer am Arbeitsplatz überwachen sollen, dürfen nicht eingesetzt werden." In English: monitoring and control systems that are meant to monitor the behaviour of employees at the workplace may not be used.
- Para. 2: where monitoring or control systems are needed for other reasons, they must be designed and arranged so that the employees' health and freedom of movement are not impaired.
- Source: [Fedlex, ArGV 3](https://www.fedlex.admin.ch/eli/cc/1993/2553_2553_2553/de).

**SECO's guidance on Art. 26** ([Wegleitung zur ArGV 3, Art. 26](https://www.seco.admin.ch/de/wegleitung-argv-3); [PDF, February 2023](https://www.seco.admin.ch/dam/de/sd-web/8lyeSNQ1DUCs/ArGV3-Artikel-26-SECO-AB-2023-DE.pdf)) is guidance, not law. It says:
- Art. 26 cannot be waived by agreement (p. 326-1; quoted in the legal check below).
- A system with a monitoring effect is allowed only if three conditions hold:
  - an other, clearly overriding interest exists ("Datensicherheit" is among the legitimate interests listed);
  - it is proportionate;
  - the employees are involved and informed in advance.
- Where behaviour and performance monitoring cannot be separated, the employer weighs the interests and gives its reasons in writing.
- Data are deleted after the shortest period fixed in advance, and archiving them "for security reasons" after the check is not allowed.
- Its examples of forbidden behaviour monitoring include software that monitors computer-based activity (e-mail, spyware, activity trackers, app or web logs, mouse or keyboard logs) and AI-based automated analyses of employee data (p. 326-2).
- Prosecuting crimes is for the police.
- The decisive test of the Federal Supreme Court (BGE 130 II 425 E. 4.4, as SECO's guidance and the legal check cite it) is whether a system is aimed exclusively or mainly at behaviour. A system with an objective monitoring effect may be allowed if it is justified, proportionate and announced in advance. In BGE 139 II 7, spyware evidence could not be used.

**OR Art. 328 and 328b** (Code of Obligations, SR 220) ([Fedlex, CO](https://www.fedlex.admin.ch/eli/cc/27/317_321_377/en)).
- Art. 328 para. 1: the employer must protect the employee's personality rights.
- Art. 328b: "The employer may handle data concerning the employee only to the extent that such data concern the employee's suitability for his job or are necessary for the performance of the employment contract. In all other respects, the provisions of the Data Protection Act … apply."

**FADP** (SR 235.1) ([Fedlex](https://www.fedlex.admin.ch/eli/cc/2022/491/en)).
- **Art. 5 let. c no. 5:** data on administrative and criminal proceedings or sanctions are sensitive personal data. An insider case's outcome often is such data.
- **Art. 22:** a data protection impact assessment is needed beforehand when processing is likely to result in a high risk to personality or fundamental rights. A programme that investigates employees is a strong candidate. *To check* by the DPO.

**For the EU subsidiary.**
- **GDPR Art. 88** lets Member States set more specific rules for employee data, "with particular regard to … monitoring systems at the work place" ([EUR-Lex](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng)). The rules for an EU subsidiary therefore come from that country's national law. In Germany, for example, a technical system that can monitor employees is subject to the works council's co-determination under §87(1) Nr. 6 BetrVG, usually through a works agreement. *Not verified* in this run, neither for Germany nor for the demo's Luxembourg subsidiary (the Labour Code's provisions on workplace monitoring).
- **The user's decision (Q5 B):** cases about the EU subsidiary's employees are enabled in the demo, with the Swiss rules. The runbook and the threat model therefore warn that a production use for an EU subsidiary needs that country's check first (IR8).
- **GDPR Art. 4(5)** defines pseudonymisation: data that "can no longer be attributed to a specific data subject without the use of additional information", kept separately and protected. Pseudonymised data are still personal data.

### The legal check of 2026-11-16

Research for the user, not legal advice; the bank's Legal decides. The question (Q7): can a clause in the employment contract make behaviour monitoring such as UEBA lawful, and if not, under which conditions is it defensible?

- **A contract clause cannot make behaviour monitoring lawful.**
  - SECO, Wegleitung zu Art. 26 ArGV 3, p. 326-1: "Es ist somit auch nicht zulässig, durch eine privatrechtliche Abmachung … von diesen Bestimmungen abzuweichen".
  - Art. 362 OR makes Art. 328b OR relatively mandatory: it cannot be changed to the employee's detriment.
  - The FDPIC (EDÖB): the employee's consent is no sufficient justification.
- **AI-based analysis is named.** SECO's examples of forbidden behaviour monitoring include AI-based automated analyses of employee data (p. 326-2).
- **Allowed for security reasons** when an overriding interest, proportionality and employee participation are all met (p. 326-2; BGE 130 II 425 E. 4.4).
- **The overriding interest of a bank** comes from FINMA Circular 2023/1, Rz 65, 77 and 80, with footnote 14 ("interne Angreifende") and footnote 20 (the evaluation of logs).
- **Defensible conditions,** all of them together:
  - a security-only purpose;
  - pseudonymised by default, revealed only on a trigger (EDÖB Leitfaden 2013, §7);
  - a monitoring regulation, and employee information and consultation (Art. 19 nDSG, Art. 5 and 6 ArGV 3);
  - a human decides (Art. 21 nDSG);
  - a DPIA (Art. 22 nDSG);
  - need-to-know access;
  - a short, fixed retention.
- **Open for Legal:**
  - whether the UEBA score is high-risk profiling (Art. 5 lit. g nDSG), and whether Art. 31 nDSG is then the basis;
  - the retention periods;
  - how the employees are involved.
- **Sources:**
  - [SECO, Wegleitung zu Art. 26 ArGV 3 (PDF)](https://www.seco.admin.ch/dam/de/sd-web/8lyeSNQ1DUCs/ArGV3-Artikel-26-SECO-AB-2023-DE.pdf);
  - [FINMA Circular 2023/1 (PDF)](https://www.finma.ch/de/~/media/finma/dokumente/dokumentencenter/myfinma/rundschreiben/finma-rs-2023-01-20221207.pdf);
  - [EDÖB, Leitfaden über Internet- und E-Mail-Überwachung am Arbeitsplatz, Privatwirtschaft (PDF)](https://www.edoeb.admin.ch/dam/de/sd-web/jYpssE3v3PL4/leitfaden_internet-unde-mailueberwachungamarbeitsplatzprivatwirt_DE.pdf).

**What follows for KNOTS** (our reading):
- **A case is an investigation of a specific suspicion, not a monitoring system.** It must start from a concrete, recorded trigger, be limited in time and scope, and be deleted when it ends without a finding.
- **The UEBA score cannot be the reason a case opens.** A score computed for every employee is exactly the kind of system Art. 26 and SECO address.
- **The case design follows the defensible conditions.** A security-only purpose (IR2's triggers), pseudonymised by default and revealed only on a trigger (IR4, IR5), a person decides (IRG2, IR5), a DPIA and the employee notice (the monitoring regulation) as required references (IR8), need-to-know access (IR3), and a short, fixed retention (IR6).
- **This ADR does not decide whether KNOTS Simple UEBA as built is lawful.** UEBA scores every user hourly, with an HR factor for the notice period. The legal check shows that no contract clause can cover it. Whether it meets the defensible conditions in production is for the bank's Legal, DPO and employee representatives (Q7, decided: unchanged in the demo, with a threat-model row and a runbook warning). This ADR decides only that the score never opens a case and is never its trigger.

### What KNOTS has today

1. **The Insider Risk team.** `insider-risk` (capability `ueba`; demo member P. Frei). The need-to-know topic `hr` exists and in the shipped baseline is granted to no team. Demo version 2 of `rbac` (C14) proposes `insider-risk`.
2. **The DLP story `SEC-INC-48198`.** A departing relationship manager copies a client list to USB. It is an `incident`, `cid`, team `insider-risk`, and its description names "Demo Employee C" in a CID field. Comments mention a legal hold "LH-2026-019" ordered by Legal, as free text only.
3. **`openUserRiskCase`** (`POST /ueba/users/{userId}/cases`, FT-020). It creates a `confidential` incident for the first UEBA team **from the score alone**, with the analyst's reason. The case text copies the public factors.
4. **The risk page** lists a user's linked work items: tickets whose signals or activity name the user. The entity neighbourhood shows edges.
5. **Need-to-know envelopes** (`vibesoar_policy.need_to_know`). Attributes are masked unless the subject holds a working business role, the topic and clearance. Every unmasked read is audited.
6. **CID masking** (`vibesoar_policy.masking`). Free text and named fields are masked for readers without need-to-know. `masked_cid_read` lets a ticket's own team read a `cid` ticket masked.
7. **No legal hold.** Retention exists for the Bronze store (`vibesoar_layers.retention`: linked signals are copied to `bronze_evidence` and kept as long as their work item). Nothing stops a purge for a legal reason.
8. **No HR or Legal role.** Approval steps cannot name a team.

## Decision

### IR1 A case is a ticket of its own: type `insider_case`, prefix `SEC-ITP`

An insider risk case is a ticket of the new type `insider_case`, prefix `SEC-ITP` (Q1, decided by the user). The prefix stands for insider threat programme; the team and the stub's title keep the name Insider Risk. It is never a child of the trigger. It **links** to it: a parent link would show the case under the incident to every reader of the incident.

**The workflow `insider_case`.** The states are `open`, `investigating`, `referred` and `closed`, with these transitions:

| From | To | Condition (code) |
|---|---|---|
| `open` | `investigating` | an assignee of the owning team |
| `investigating` | `referred` | an outcome `referred_hr` or `referred_legal` with its reference |
| `investigating` | `closed` | outcome `no_finding`, with a rationale |
| `referred` | `closed` | the receiving function's outcome recorded (reference, date), never its content |

- **Owner team:** the case belongs to the team that owns insider risk (`insider-risk` in the demo). Its readers are decided by IR3, never by the trigger's readers.
- **Classification:** at least `confidential`. `cid` when its evidence holds client-identifying data (`SEC-INC-48198`'s client list is CID).
- **Review date.** Every case has a review date (IR6). Past it, the case shows `review_overdue`, and no new evidence may be added until Legal extends it or the case closes.

### IR2 It opens only from a specific trigger, and records it

`openInsiderCase` needs a **trigger**: `kind`, `reference` and a `summary`. The case records the trigger, and the trigger never changes.

| Trigger kind | Reference | Opened by |
|---|---|---|
| `dlp_incident` | an `incident` whose signals come from a DLP source (`dlp-gateway`) or carry category `data-loss`, e.g. `SEC-INC-48198` | a member of the owning team |
| `security_incident` | an `incident` in which the subject's own conduct is suspected (not a victim), with the incident responder's note | a member of the owning team |
| `hr_referral` | HR's written referral, its reference number (the text stays with HR) | a `hr_case_officer` |
| `whistleblowing_report` | the reference in the bank's whistleblowing system (the report stays there) | a member of the owning team, with Legal's approval before the case leaves `open` |
| `legal_request` | Legal's reference (for example a prosecutor's request) | a `legal_counsel` |

**Floors in code** (IRG1 to IRG8). No configuration can lift them, and each refuses with a reason code:
- **IRG1 Never from UEBA.** A trigger is never a UEBA score, band, verdict or factor, of the built-in or an external product (`trigger_ueba_not_allowed`). The risk page offers no way to open an insider case. A score may be attached as context **after** a case opened, read under the existing `hr` topic rules, and it is shown as context, never as the trigger.
- **IRG2 Never automatic.** A case is opened by a person. No automation, playbook, decision flow, detection rule or schedule may open one (`trigger_not_by_person`).
- **IRG3 No watchlists.** There is no "watch this employee" function: no saved query, alert or monitoring rule on a named person or pseudonym, inside or outside a case (`watchlist_not_allowed`).
- **IRG4 The subject is in the trigger.** For a ticket trigger, the subject's user entity must be in the trigger's entity references or signals (`subject_not_in_trigger`). For HR, whistleblowing and Legal triggers, the person who opens the case names the subject, and the reference vouches for it.
- **IRG5 The trigger is readable by the opener** under today's rules, and it is not tagged `testing` unless the case is too.
- **IRG6 No new collection without Legal.** Evidence is what existing logs already hold. A **collection request** (for example, a review of a past mailbox period) is a step of its own:
  - it names the sources, a past time window and a reason;
  - a `legal_counsel` approves it, someone other than the requester;
  - its window is never longer than the configured maximum.

  Real-time covert monitoring of the subject is not a KNOTS function (BGE 139 II 7).
- **IRG7 One subject per case.** A second person is a second case with its own trigger.
- **IRG8 The legal entity must be covered.** The subject's legal entity (from the directory) must be listed in the `insider` domain (`legal_entity_not_covered`). Version 1 lists the bank (`CH`) and the EU subsidiary (`LU`), both under the Swiss rules (Q5, decided by the user). A person of no listed entity, for example an external contractor's employee, cannot be a subject.

### IR3 Who sees what: the stub, the case and the identity

There are three levels, decided in `vibesoar_policy` (contract change: a read level `stub`):

| Reader | Sees | Never sees |
|---|---|---|
| SOC roles (`analyst_l1`, `analyst_l2`, `incident_responder`, `soc_lead`) not in the owning team | the **stub**: id, type, state, owning team, created date, review date, and the fixed title "Insider risk case" | the trigger, the subject (identity or pseudonym), description, activity, evidence, links, priority |
| the owning team, holding the new topic `insider` (`needToKnow.insider.grantedToTeams`) | the **case**, pseudonymised (IR4) | the identity, until a reveal names them |
| `hr_case_officer`, `legal_counsel` | the case, pseudonymised, while a decision of theirs is pending on it or they are named on it | the identity, until a reveal names them |
| `auditor` | the case, pseudonymised, read only, with every approval, reveal record and hold | the identity, the evidence payloads |
| `platform_admin`, `employee`, everyone else | nothing (404) | everything |

- **Every read of a case** (not of a stub) is one sensitive-read audit record (NFR-06). Every read with the identity shown is one more, `insider.subject_read`.
- **The topic `insider` is separate from `hr`.** Holding one gives nothing of the other.
- **Roles.** `hr_case_officer` and `legal_counsel` are new business roles (contract change; realm change). They do only this:
  - read cases where they are named or a decision is pending;
  - decide reveal steps (`hr_case_officer` the HR step, `legal_counsel` the Legal step);
  - `legal_counsel` also decides collection requests, extensions and legal holds (IR7).

  They read no other ticket type, decide no action run and see no signals.

### IR1 and IR3 amendment (AN-047, the user's decision of 2026-11-20): a case never below its trigger, and a `cid`-cleared investigator

AN-026 found (F1) that the API accepted a case classified below its trigger: SEC-INC-48198 is `cid` (its client list), yet spec 23 opened its case as `confidential`, because nobody of the owning team was cleared for `cid`. The user decided: add a `cid`-cleared investigator, and refuse a case below its trigger.

- **The floor (IR1).** `openInsiderCase` refuses a classification below the trigger's: 422 `validation_failed`, `details.reason` `classification_below_trigger` (`floor` `IR1`). A case opened without a classification takes the trigger's (at least `confidential`), so a case from a `cid` trigger is `cid`. The trigger's classification, per kind:
  - `dlp_incident`, `security_incident`: the incident's own, read by the server;
  - `hr_referral`, `whistleblowing_report`, `legal_request`: KNOTS holds nothing of the report (its text stays with HR, the whistleblowing system or Legal; the start approval of a whistleblowing case, AN-044, comes after the opening and carries no classification), so the opener declares the report's classification (`triggerClassification`). An incident trigger cannot declare one (the incident's own counts).
  - Not found (no declaration, an incident that does not exist): 422 `trigger_classification_unknown`, fail closed. `insider.case_opened` records the trigger's classification.
- **No path lowers a case.** Nothing changes a case's classification after the opening: `updateTicket` (`ticket.reclassify`) answers a case as a ticket that does not exist (IR4's closed door), the policy refuses `ticket.reclassify` and `ticket.reclassify_decide` on a case, no route proposes a downgrade, and the database refuses every lowering without an approved reclassification (migration 0005), which never exists for a case. A route that changes a case's classification later must apply the floor.
- **The investigator (IR3).** A demo person, E. Sutter (`esutter`): `analyst_l2` in `insider-risk` only, with `cid` clearance. The rules are the existing `analyst_l2` rules for `insider_case`; the access content is unchanged. The limit is code (`vibesoar_policy.classification.ceiling_clearance`, AN-046's pattern): a person whose teams are all teams that own insider risk (`needToKnow.insider.grantedToTeams` and their IdP groups) keeps `cid` only on `insider_case`. On every other ticket, the team's own incidents included, she is held at `confidential`: read masked or not at all, never revealed, signals unread, entity reads at `confidential`. A person also in another team keeps the IdP's clearance (that team's work decides). The sweep checks it (`insider_cid_on_cases_only`).
- **What changes for the team.** A `cid` case is read in full (pseudonymised) and worked only by a `cid`-cleared member; P. Frei (`confidential`) reads it masked and does not work it. The story of SEC-INC-48198's case moves to E. Sutter: the seeded SEC-ITP-48199 is opened and worked by her (P. Frei follows it as a watcher), and spec 23's new case is hers.
- **Residual (accepted by the user's coordinator, 2026-11-21).** While no version names the insider teams (the shipped baseline, C14), the limit has nothing to apply to, and E. Sutter is a plain `cid` analyst of `insider-risk` (for example `cid.reveal` on the team's own `cid` incidents). On a homelab, Keycloak is recreated for her only after the analyst version is in PROD.
- **Follow-up.** A trigger raised to `cid` after the opening does not raise its case.

### IR1 amendment (AN-054): a case follows its trigger upward, and is never lowered

AN-047's follow-up: the floor was checked only at the opening, so a case stayed `confidential` when its trigger incident was later raised to `cid`, and its readers without `cid` kept reading what is now client-identifying data.

- **The trigger rises.** `updateTicket` (`ticket.reclassify`) is the only path that raises an incident; no route decides a reclassification, and a breach's raise concerns a `data_breach`, never a trigger. In the same transaction as the incident's raise, every case whose trigger is that incident (open, closed or deleted) and which sits below the new level rises to it (`vibesoar_api.insider_cases.follow`). KNOTS writes it in system scope, so no generic ticket route reaches a case (IR4's closed door). A failure on a case rolls back the incident's raise. `openInsiderCase` reads the incident `FOR SHARE`, so an opening and a raise of its trigger never interleave.
- **The investigator raises.** `raiseInsiderCaseClassification`: a person who works the case (its owning team) and is cleared for the new level on a case (so `cid` needs a `cid`-cleared person), with a note, for a case of any trigger kind (stricter than the outside triggers only: an investigator who learns that the case holds client-identifying data protects it at once). Upward only (422 `classification_not_raised`). No four-eyes: a raise only protects, like a ticket's upgrade.
- **Never lower.** A trigger that falls changes no case. AN-047's refusals stay: `updateTicket` answers 404 for a case, the policy refuses `ticket.reclassify` on it, the database refuses an unapproved lowering (migration 0005).
- **Who loses sight.** A reader without clearance for the new level reads the case masked from then on. In the same transaction, every approved reveal whose requester or any named reader lacks that clearance ends (`expired`, its own `insider.reveal_expired`, reason `classification_raised`; a reveal cannot drop one reader, so the cleared ones ask again). An assignee without it is unassigned. Watchers stay. A person the directory no longer knows counts as not cleared.
- **Events and record.** One `insider.case_raised` per case (one audit record and one system note). Its payload holds the levels, the source, the trigger's id or the person, who raised the trigger, the reveals ended, the previous assignee and the note's SHA-256, never the note. The note's sentence names the levels and the trigger only, and no notification is sent. It is not a system kind (`outbox_system_kind`), because the API emits it within the raising person's request. Each raise is a row of `insider_case_raises` (migration 0062). It has forced row level security and is append-only. Its note is pseudonymised, masked for a reader without clearance, and erased with the deleted case, but never while a legal hold holds the case (the guard in the database too). The case page shows the raise (`classificationRaises`).

### IR4 The subject is pseudonymised, everywhere, for everyone

**The pseudonym.** At creation, the case gets one pseudonym for its subject, `Subject <letter>` with an id `psn-<16 hex>`, random per case. Two cases about the same person have different pseudonyms.

**The link.** The link from pseudonym to user entity lives in `insider_case_subjects`, with forced row level security and no read grant to `app_rw`. Only two `SECURITY DEFINER` functions read it, and both check in the database:
- `insider_subject_reveal(case, session)` checks an active reveal for the session's person;
- `insider_subject_match(case)` is for the server's own checks: IRG4, the earlier-case count.

This is the bank's version of GDPR Art. 4(5)'s "additional information … kept separately".

**Earlier cases.** A keyed hash of the subject (HMAC, key from the secrets provider, NFR-08; never in the database) lets the server tell the owning team "this subject has 2 earlier cases (SEC-ITP-…, SEC-ITP-…)" without telling it who.

**Inside the case, KNOTS replaces every reference to the subject** with the pseudonym, whoever reads, until that reader holds a reveal. This covers:
- the user entity and its aliases (logins, UPN, mail addresses);
- display names;
- the subject's devices, named as `Subject A's device 1`;
- the subject's mailbox and OneDrive.

It applies in the description, the activity, entity references, evidence payloads (signals, Bronze rows linked to the case, enrichment sections) and attachment metadata. Evidence text is redacted by the same rules the enrichment uses to find the entities (`identity_risk`, `access`), plus the directory's aliases.

**No path from a person to a case, for anyone, before a reveal.** The following leave insider cases out, for every reader:
- the risk page's linked work items (`ueba_risk`);
- entity neighbourhoods and the graph;
- entity and ticket search;
- the `involved` filter;
- the trigger incident's links;
- notifications;
- the markdown reference renderer, which shows a stub's fixed title;
- exports, except the audit export (pseudonyms only).

After a reveal, only the named reveal holders see the identity, and only inside the case. Each such path gets its own test (AN-023).

**What pseudonymisation cannot do.** It cannot unteach what the trigger's readers already saw. The SOC analyst who triaged the DLP signal of `SEC-INC-48198` saw the login. The case protects everyone else, and the time after. This residual goes into the threat model.

**Audit records and events carry the pseudonym id, never the user id.** The audit chain is append-only (NFR-06), so deleting the link after retention (IR6) leaves no identity in it.

### IR5 The reveal: four-eyes, HR and Legal

`requestSubjectReveal`:
- **Who asks:** a member of the owning team.
- **What it names:** a reason, the readers (the requester plus at most 4 named persons of the owning team, `hr_case_officer` or `legal_counsel`) and a duration (default 14 days, at most 30).
- **The steps:** two approval steps in order, on subject `insider_reveal` with the scope `group` of ADR 0028 PD7:
  1. `hr_case_officer` of group `hr-er`;
  2. `legal_counsel` of group `legal`.
- **Floors in code:**
  - the two approvers are distinct persons;
  - neither is the requester or a reader named in the request;
  - one rejection ends the request.
- **The approvers decide without the identity.** They see the pseudonymised case, the trigger and the reason. HR may need the identity to know whether a referral matches; that is the HR referral path, where HR opened the case.
- **After approval:** each named reader holds the reveal until its end. A reveal never outlives the case's closure, and renewing it needs the same two steps.
- **The DPO is informed** that a reveal happened (case id, date, approvers), never of whom (Q3).

### IR6 Time limits and deletion

All values come from the `insider` domain, with ceilings in code:

| What | Demo value | Ceiling in code |
|---|---|---|
| review period | 30 days | 90 days |
| extension | by `legal_counsel`, with a reason, each up to the review period | the total case duration is at most 365 days |
| collection window (IRG6) | 90 days back | 365 days |
| retention after `no_finding` | 30 days, then the subject link and the evidence copies are deleted and the case keeps only its stub, trigger kind and approvals | 90 days |
| retention after `referred_hr` | 2 years | 10 years |
| retention after `referred_legal` | until Legal releases its hold (IR7) | none |

Deletion is a sweep (`vibesoar.insider.retention`, daily). Each deletion is one audit record with the case id and what was deleted. A legal hold (IR7) suspends deletion. A case closed `no_finding` is deleted on time: this is SECO's "shortest period fixed in advance". The values are the bank's choice; ours are demo values, `validated: false`.

### IR7 Legal hold, for every ticket

A **legal hold** (`LH-<n>`, a record, not a ticket) freezes evidence. It is not specific to insider cases: a breach ticket (ADR 0028) or an incident can be held too.

- **Ordered by** a `legal_counsel`, with Legal's reference (the demo's `LH-2026-019`) and a reason.
- **Scope:** one or more tickets with their children and links. It holds:
  - their attachments;
  - their linked signals and the Bronze rows of those signals (copied into `bronze_evidence` at once if not yet copied);
  - their enrichment sections, as a snapshot at the time of the hold;
  - their action-run results;
  - their activity, which is append-only already.
- **Effect:** every path that deletes checks holds first. Retention (IR6), the Bronze purge (`vibesoar_layers.retention`), signal purge, attachment removal and the ADR 0028 breach retention all refuse a held object with `legal_hold`. Attachments of a held ticket cannot be removed. *To check:* every delete path, listed in AN-024.
- **External holds** (an Exchange litigation hold on the mailbox, the OneDrive, a device image) are tracked as **hold tasks** with the product, the object and the person who confirmed it. They are done in the product. A connector action for them is not in this run.
- **Release:** requested by a `legal_counsel` and approved by a second person (four-eyes, NFR-05), never the requester or the orderer. One `group` step names one group, so who approves is a choice of the `rbac` content, not of the moment:
  - the demo: a second `legal_counsel` (`{ roles: [legal_counsel], scope: group, group: legal }`);
  - the alternative a bank may set: the DPO (`{ roles: [approver], scope: group, group: dpo-ch }`, a bound group under ADR 0028 PD7).

  After the release, the normal retention runs from that day.
- **Visible to:** the readers of the held tickets (as a banner), `legal_counsel` and `auditor`.

### IR8 The `insider` configuration domain

New, under ADR 0017, with the full life cycle:

```
config/insider/
  guardrails.yaml   trigger kinds enabled, legal entities covered, review and retention values,
                    reveal duration and readers, collection window, the DPIA and the employee
                    notice references
  tests/*.yaml      the suite: triggers accepted and refused, reveals, deletions due
```

- **The owner** is the DPO team `dpo-ch` (Q4, decided by the user; setting `VIBESOAR_CONFIG_INSIDER_OWNER_GROUP`, default `dpo-ch`, approving role `approver`). The DPO team members hold `approver` bound to their group (ADR 0028 PD7); an owner approval of a configuration version is not an approval step, so the guard does not block it.
  - **Independence.** `dpo-ch` is independent of the team that investigates (`insider-risk`) and of the CISO office that directs it. Owning the domain gives the DPO no read of any case. Legal stays the second reveal approver (IR5) and decides collection requests, extensions and holds (IR7).
  - Any change that **widens** needs the owner's approval: a new trigger kind, a new legal entity, a longer period, more readers.
  - A narrowing needs only the two platform admins of ADR 0017.
- **Version 1** is the shipped baseline:
  - trigger kinds as in IR2;
  - the legal entities `example-privatbank-ag` (`CH`) and `eu-subsidiary` (`LU`), both under the Swiss rules. The `LU` entry carries a `notes` line with the warning below;
  - the demo values of IR6;
  - `dpiaReference` and `employeeNoticeReference` set to demo values, and `validated: false`.
- **Guardrails in code:**
  - IRG1 to IRG8;
  - the ceilings of IR6;
  - a version without a `dpiaReference` (FADP Art. 22) or an `employeeNoticeReference` (SECO and Art. 5 and 6 ArGV 3: employees informed and consulted in advance) is refused, and so is a legal entity without a country code.
- **The EU subsidiary warning** (Q5). The runbook and the threat model say: a production use for an EU subsidiary needs that country's check first, under the GDPR Art. 88 national rules (in Germany, for example, a works agreement under §87(1) Nr. 6 BetrVG). The demo applies the Swiss rules to `LU` by the user's decision; the Luxembourg rules are not verified.
- **Failing closed.** If no `insider` version can be loaded, no case can be opened, revealed, extended or released (`insider_config_unavailable`). Reads of existing cases keep working, and the retention sweep waits (it never deletes on an unknown configuration). Other routes are unaffected (FT-093's amendment).

### IR9 What changes for the UEBA risk page and `SEC-INC-48198`

- **`openUserRiskCase`** (Q6) stays, for its security purpose: an account that looks compromised, with the verdict "likely victim".
  - It routes to the first detection team (SOC L2), not to `insider-risk`.
  - Its text says "possible account compromise", not "insider-risk case".
  - It can never create an `insider_case`.

  This changes FT-020's behaviour and its e2e spec 20 (AN-023, e2e change needed).
- **`SEC-INC-48198`** stays the DLP incident: the security event with its FINMA obligation.
  - Its description loses the subject's name: the DLP alert's entity references remain for the incident's readers.
  - The insider case `SEC-ITP-<n>` opens from it with trigger `dlp_incident`.
  - The free-text "Legal hold … LH-2026-019" comment becomes a real hold record on both tickets.

  This is a demo change (AN-026).

### IR10 Events, audit and activity

Every mutating route writes one audit record and one activity entry. The events are:
- `insider.case_opened` (with the trigger kind and the trigger's id, never the subject)
- `insider.reveal_requested`, `insider.reveal_decided`, `insider.reveal_expired`
- `insider.subject_read`
- `insider.collection_requested`, `insider.collection_decided`
- `insider.extended`, `insider.closed`, `insider.deleted`
- `legal_hold.ordered`, `legal_hold.task_confirmed`, `legal_hold.released`

Activity on the case uses pseudonyms. Activity on the trigger shows only "linked to an insider risk case", and only to the case's readers. Notifications say "An insider risk case needs your decision", with the link, and nothing else (NFR-07).

## Consequences

- The SOC keeps its view of security events. Insider cases sit beside them with their own readers, and no search, page or notification ties a person to a case.
- HR and Legal decide reveals in KNOTS. Their decision is recorded, bound to a reason, a list of readers and a duration, and audited per read.
- A case without a finding disappears after 30 days in the demo data, except its stub, trigger kind and approvals. Internal audit can still check that the process ran.
- Legal holds become records that the retention paths obey, for every ticket. Today they are only a sentence in a comment.
- More roles (`hr_case_officer`, `legal_counsel`), groups (`hr-er`, `legal`), demo people, a topic, a read level, a domain, a workflow, two migrations and a realm change.
- The DPO owns the guardrails (`insider`), is told of every reveal, and never sees an identity. Legal decides the second reveal step, collections, extensions and holds. The investigating team owns neither.
- Cases about the EU subsidiary's employees work in the demo under the Swiss rules. A bank must not take that into production for an EU entity without that country's check (the runbook warning).
- The legal check of 2026-11-16 changes no code. It confirms the design's floors (trigger only, pseudonyms, a person decides, DPIA and notice references, need-to-know, fixed retention) and leaves KNOTS Simple UEBA an open risk for Legal (Q7).
- The pseudonymisation is a serialization rule over many paths. Its risk is a path that is forgotten, so AN-023 lists each path with a test, and the threat model gets a row per residual.

## Alternatives

- **A flag on incident** (`insiderCase: true`) with stronger masking. Rejected:
  - the incident's readers would always see that the case exists and what it is about;
  - the trigger and the case would share one classification and one team;
  - the time limits and deletion would apply to the security incident too.
- **Masking only, no pseudonym.** Rejected: the owning team needs to tell subjects apart in its notes ("Subject A copied …") without naming them.
- **A global pseudonym per person.** Rejected: it links cases about the same person for everyone who sees two pseudonyms. The server-side keyed count (IR4) gives the team the same signal without the link.
- **Reveal by Legal alone, or by the case owner with an audit record.** Rejected for the default: the user asked for HR and Legal. Q2 keeps the options.
- **Open a case from a UEBA threshold** (for example score ≥ 80). Rejected by IRG1: that is blanket behaviour monitoring turned into investigations (ArGV 3 Art. 26, SECO).

## Decisions for the user

| # | Decision | Options | Recommendation | Decision of the user |
|---|---|---|---|---|
| Q1 | How a case is modelled, and its prefix | **A** new ticket type `insider_case`, prefix `SEC-IRC` (insider risk case). **B** new type, prefix `SEC-ITP` (insider threat programme). **C** a flag on `incident` with stronger masking. | **A.** Its own readers, its own workflow, time limits and deletion, which must not touch the security incident. `SEC-IRC` matches the team's name, "Insider Risk". The prefix can never change once used (ADR 0009). | Decided by the user 2026-11-16: **B**, type `insider_case`, prefix `SEC-ITP` (insider threat programme). The team keeps the name Insider Risk. |
| Q2 | Who may reveal the subject | **A** HR then Legal, two distinct people, neither the requester (`hr_case_officer` in `hr-er`, `legal_counsel` in `legal`). **B** Legal alone, HR informed. **C** A plus the DPO as a third step. | **A.** What the user asked for. It separates the employment view (HR) from the legal view (Legal). C adds a step without new information. The DPO is informed instead (Q3). | Decided by the user 2026-11-16: **A**, HR then Legal, two distinct people, neither the requester (recommended). |
| Q3 | Is the DPO told of reveals? | **A** informed that a reveal happened (case, date, approvers), never of whom. **B** not informed. **C** the DPO approves (as Q2 C). | **A.** The DPO oversees the processing (FADP; for the subsidiary, GDPR Art. 39) without becoming one more person who knows the identity. | Decided by the user 2026-11-16: **A**, the DPO is told that a reveal happened (case, date, approvers), never whom (recommended). |
| Q4 | Owner of the `insider` configuration domain | **A** Legal (`legal`). **B** the DPO (`dpo-ch`). **C** the CISO office. | **A.** The guardrails are an employment-law reading. Their owner must be independent of the team that investigates; the CISO office directs that team. B is a close second. | Decided by the user 2026-11-16: **B**, the DPO team `dpo-ch` owns `insider`. It is independent of `insider-risk` and the CISO office; Legal remains the second reveal approver (IR8). |
| Q5 | Cases about EU subsidiary employees | **A** disabled in version 1; the subsidiary enables `LU` with its own DPIA and employee notice reference. **B** enabled with the Swiss rules. | **A.** GDPR Art. 88 leaves workplace monitoring to national law, which we have not verified. Fail closed. | Decided by the user 2026-11-16: **B**, enabled with the Swiss rules. The runbook and the threat model warn that a production use for an EU subsidiary needs that country's check first (GDPR Art. 88 national rules, e.g. a German works agreement under §87(1) Nr. 6 BetrVG); not verified (IR8). |
| Q6 | `openUserRiskCase` on the risk page | **A** keep it for "possible account compromise", routed to SOC L2; it can never open an insider case. **B** remove it. **C** keep it as it is (a confidential incident for `insider-risk` from the score). | **A.** C is the "case from a score" path IRG1 forbids. A keeps the security use of UEBA (a likely victim) and changes spec 20. | Decided by the user 2026-11-16: **A**, possible account compromise, routed to SOC L2, never an insider case; spec 20 changes (recommended). |
| Q7 | KNOTS Simple UEBA's HR factor (notice period) and hourly scoring of all users | **A** unchanged in the demo; a threat-model row and a runbook warning that a bank must clear UEBA with Legal, the DPO and the employee representatives before production (ArGV 3 Art. 26, SECO). **B** the HR factor off by default. **C** UEBA off by default. | **A** for this run. It is outside what was asked, but material: SECO names AI-based analysis of employee data as an example of forbidden behaviour monitoring. The bank decides. KNOTS makes sure the score never opens a case. | Decided by the user 2026-11-16: **A**, unchanged in the demo, a threat-model row and a runbook warning (recommended). The legal check of 2026-11-16 (Context) adds: a contract clause cannot make it lawful; defensible only under the listed conditions, with FINMA Circular 2023/1 as the overriding interest; profiling, retention and employee involvement open for Legal. |
| Q8 | External legal holds (mailbox, OneDrive, device) | **A** tracked as hold tasks, done in the product, confirmed in KNOTS. **B** also connector actions (`mail.litigation_hold` and others) with approval. | **A** now, B later. New action kinds need their own risk class, dry run and mock. The hold's evidence value comes from the product's own hold, which KNOTS only records. | Decided by the user 2026-11-16: **A**, hold tasks confirmed in KNOTS; connector actions later (recommended). |
