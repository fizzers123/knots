# ADR 0028: Personal-data breach handling: assessment, register, notifications

- Status: Accepted (2026-11-16). Drafted 2026-11-15 for the ANALYST run (`ANALYST_BACKLOG.md` AN-010 to AN-015); the user decided Q1 to Q7 on 2026-11-16 (table at the end) and accepted the ADR the same day (AN-001).
- Builds on: NFR-04, NFR-05, NFR-06, NFR-07, NFR-13; ADR 0017 (configuration as versioned content; the `compliance` domain of FT-050 and its 2026-11-14 amendment); ADR 0009 (ticket ID prefixes); ADR 0024 (owner teams); the compliance package (`packages/compliance`, VS-027) and the API module `vibesoar_api.compliance`.
- Changes: adds a ticket type, a workflow, a configuration domain (`privacy`), three reporting regimes, an approval step scope `group` and a guard that binds the DPO teams' `approver` rights to their own steps. Nothing that exists today changes behaviour on the day it is merged: the existing regimes (FINMA, ISG, DORA) and their clocks stay byte for byte, and the new types are denied to everyone until an RBAC version that names them is promoted.

> **Decision support, not legal advice.** As in `packages/compliance/README.md`: KNOTS suggests, computes, drafts and records. A person decides. Every new regime and threshold ships with `validated: false` until the bank's DPO and Legal have reviewed it against the current text.

## Context

The user asked (2026-11-15) for personal-data breach handling: data-protection regimes as data, a breach assessment on the incident (personal data categories, approximate number of people affected, risk rating, DPO sign-off), a breach register, and the authority notifications and data-subject notices with four-eyes. The demo story: the credential stealer of `SEC-INC-48213` had access to mail, so it may be a personal-data breach.

### What the law says

The bank is Swiss (the controller for its own processing is Example Privatbank AG, Zurich). Its EU subsidiary (Luxembourg in the demo seed: `PRT-LU-01`, the joiner `ACC-JNR` of D. Weber) is a controller in its own right for its processing.

**Switzerland: FADP (SR 235.1) and its ordinance (DSV, SR 235.11).** The Swiss English translations on Fedlex have no legal force; the German, French and Italian texts are binding.

- **What a breach is.** FADP Art. 5 let. h: "a breach of security that leads to the accidental or unlawful loss, deletion, destruction or modification or unauthorised disclosure or access to personal data" ([FADP](https://www.fedlex.admin.ch/eli/cc/2022/491/en)).
- **Report to the FDPIC.** FADP Art. 24 para. 1: the controller notifies the FDPIC of a breach "that is likely to lead to a high risk to the data subject's personality or fundamental rights **as quickly as possible**" (German: "so rasch als möglich"). The official English says "as quickly as possible", not "as soon as possible". The Act and the ordinance set **no hour limit**.
- **Content.** Art. 24 para. 2: at least the nature of the breach, its consequences and the measures taken or planned. DSV Art. 15 para. 1 lists more: the type of breach; its time and duration if possible; the categories and approximate amount of personal data, if possible; the categories and approximate number of data subjects, if possible; the consequences, including the risks for data subjects; the measures taken or planned; and a contact person. DSV Art. 15 para. 2: what is not known yet is supplied as quickly as possible, so a report comes in phases ([DSV](https://www.fedlex.admin.ch/eli/cc/2022/568/en)).
- **Processors.** Art. 24 para. 3: a processor notifies the controller of **any** breach as quickly as possible, with no risk threshold.
- **Informing data subjects.** Art. 24 para. 4: the controller informs data subjects "if this is required for their protection or if the FDPIC so requests". This test is separate from the high-risk test of para. 1 (FDPIC guidelines §2). Para. 5 lets the controller limit, delay or dispense with it for overriding third-party interests (Art. 26 para. 1 let. b), a statutory duty of confidentiality, impossibility or disproportionate effort, or when a public announcement informs equally well. DSV Art. 15 para. 3: the information covers the type of breach, the consequences, the measures and a contact, "in simple and comprehensible language".
- **Forwarding to the NCSC.** Art. 24 para. 5bis (in force since 1 April 2025): with the controller's consent, the FDPIC may forward the notification to the National Cyber Security Centre. The ISG report to BACS is a separate duty, and the `ch-isg` regime already tracks it.
- **Use in criminal proceedings.** Art. 24 para. 6: a notification may be used against the person who made it in criminal proceedings only with that person's consent.
- **Documentation.** DSV Art. 15 para. 4: the controller documents the breaches: a summary of the circumstances, their effects and the measures taken. The documentation is kept for at least two years "from the time of the report under paragraph 1". The text does not say expressly whether a breach that was never reported must also be documented. This ADR documents **every** breach. That is the bank's policy, not a statutory certainty (below, PD4).
- **The FDPIC's guidance.** [Guidelines on reporting data security breaches and informing data subjects in accordance with Article 24 FADP](https://www.edoeb.admin.ch/en/guidelines-data-breach), version 1.2 of 23 April 2025:
  - §1.3: report as soon as possible after becoming aware. In a ransomware case the controller "cannot wait … for the results of more lengthy investigations".
  - §1.4 and §1.5: voluntary reports below the threshold are accepted. The portal confirms the time of a report and allows follow-up reports.
  - §1.6: encrypted data do not need to be reported; pseudonymised data may need to be.
  - §1.7: reports are, in principle, official documents under the Freedom of Information Act.
  - §1.8: not reporting is not a criminal offence under the FADP. Insufficient minimum data security can be (Art. 61 let. c).
  - Reports go through the FDPIC's [DataBreach portal](https://databreach.edoeb.admin.ch/), which issues a confirmation.

**EU subsidiary: GDPR (Regulation (EU) 2016/679)** ([EUR-Lex](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng)).

- **What a breach is.** Art. 4(12): "a breach of security leading to the accidental or unlawful destruction, loss, alteration, unauthorised disclosure of, or access to, personal data transmitted, stored or otherwise processed".
- **Art. 33(1).** The controller notifies the supervisory authority competent under Art. 55 "without undue delay and, where feasible, not later than 72 hours after having become aware of it", "unless the personal data breach is unlikely to result in a risk". A notification later than 72 hours "shall be accompanied by reasons for the delay".
- **Art. 33(2).** A processor notifies the controller without undue delay.
- **Art. 33(3).** The content: the nature of the breach, including where possible the categories and approximate numbers of data subjects and of records; the DPO's or another contact; the likely consequences; and the measures taken or proposed.
- **Art. 33(4).** Information may be provided in phases without undue further delay.
- **Art. 33(5).** "The controller shall document any personal data breaches, comprising the facts relating to the personal data breach, its effects and the remedial action taken." The EDPB reads this as all breaches, notified or not, and notes that the GDPR sets no retention period for this documentation ([EDPB Guidelines 9/2022](https://www.edpb.europa.eu/system/files/2023-04/edpb_guidelines_202209_personal_data_breach_notification_v2.0_en.pdf), version 2.0 of 28 March 2023, paras. 121 to 124).
- **Art. 34.** On a likely **high** risk, the controller communicates the breach to the data subjects without undue delay (34(1)), "in clear and plain language" with the content of 33(3)(b) to (d) (34(2)). The duty does not apply when (34(3)):
  - the data were unintelligible to the attacker, for example encrypted;
  - later measures mean the high risk is no longer likely to materialise;
  - it would take disproportionate effort, in which case a public communication replaces it.

  The authority may require the communication, or decide that an exception applies (34(4)).
- **Awareness.** The EDPB says the controller is "aware" when it "has a reasonable degree of certainty that a security incident has occurred that has led to personal data being compromised". It allows a short investigation before that point, which "should begin as soon as possible" (Guidelines 9/2022, paras. 31 and 34).
- **Which authority.** For cross-border processing, the lead authority is that of the main or single establishment (Art. 56(1)); the paragraphs on non-EU controllers (paras. 72 and 73) do not apply to an EU subsidiary acting through its own establishment. In the demo the subsidiary's authority is Luxembourg's CNPD. *To check* by the subsidiary's DPO: which authority is competent for the real subsidiary.
- **Special categories and criminal data** (Art. 9 and Art. 10) raise the risk. Swiss law counts data on administrative and criminal proceedings and sanctions, and on social assistance, as sensitive (FADP Art. 5 let. c), which is broader than GDPR Art. 9.
- **DORA.** DORA's incident reporting (the existing `dora` regime) does not replace Art. 33: DORA contains no derogation from it, and the EDPB treats other incident-reporting duties as "in addition to, and separate from" GDPR notification (Guidelines 9/2022, para. 134).
- **Worked examples:** [EDPB Guidelines 01/2021](https://www.edpb.europa.eu/our-work-tools/our-documents/guidelines/guidelines-012021-examples-regarding-personal-data-breach_en). Cases 05 to 07 cover exfiltration (07 is credential stuffing against a bank) and cases 10 and 11 stolen devices, encrypted and not.

**Where the law leaves room.** Six points depend on the controller's judgment:
- "as quickly as possible" (FADP);
- "without undue delay" (GDPR Art. 33 and 34);
- "where feasible" (GDPR Art. 33(1));
- the risk thresholds ("unlikely to result in a risk", "high risk");
- when the controller is "aware";
- whether informing data subjects is "required for their protection".

KNOTS does not decide these. It makes the bank's reading **data**, records the person's decision with a rationale, and shows statutory deadlines and the bank's own targets as different things.

### What KNOTS has today

From the code:

1. **Reporting regimes as data.** `packages/compliance/src/vibesoar_compliance/data/regimes/` holds `finma`, `ch-isg` and `dora`, each `validated: false`. They are versioned content in the `compliance` domain (`config/compliance/`, FT-050). A deadline is the earliest of its offsets from `discovered`, `classified` or `previous_submission` (`DeadlineOffset`, `DeadlineRule`). Guardrail CMP2 requires that every clock runs from awareness. In-flight clocks take the earlier of the two versions' due times.
2. **Obligations per ticket.** `vibesoar_api.compliance` serves `listReportingObligations` (one per regime for the ticket's type), `decideReportingAssessment` (the human decision; the first positive decision sets `classified`), `createReportDraft` (Markdown from the ticket and its entity graph, CID removed, **not stored**) and `createReportSubmission` (records a submission made outside KNOTS, with the authority's reference). Regimes apply by `ticketTypes`. Suggestions come from signals derived from the entity graph (`vibesoar_compliance.signals`): `credential_theft`, `cid_affected`, `eu_entity_affected` and others.
3. **No personal-data vocabulary.** No signal says "personal data", nothing records data categories or the number of people, and there is no DPO team or sign-off.
4. **The demo already hints at breaches.** `SEC-INC-48226` (the EU subsidiary's managed print provider, ransomware, exfiltrated print spool files with client correspondence) says "the subsidiary's DPO is involved for GDPR notifications". `SEC-INC-48213` (Jana Meier's laptop, credential stealer) holds browser credentials and mail.
5. **Four-eyes approvals** exist for requests, action runs, access sessions, reclassification and suppressions. Steps are scoped `any`, `assignment_group`, `data_owner` or `assigned` (`approvals.yaml`, `ApproverScope` in `vibesoar_policy.policy_set`). No step can name a specific group such as "the DPO office".
6. **`approver` decides globally.** In the baseline `roles.yaml`, `approver` holds `action_run.decide`, `access_session.decide`, `ticket.decide` and `ticket.reclassify_decide`, all `global`. It fits every step that names its role with scope `any`: the `medium`, `high` and `critical` action-run steps, the blast-radius step, `accessSession`, `joiner`, `service_request`, `security_exception` and the second step of `access_request`. It has no work rights on tickets (`ticket.read: approval`). Every `approver` decision needs step-up MFA (`activation.yaml`, `stepUp`).
7. **One owner team per configuration domain.** `owner_for` (`vibesoar_api.config.settings`) returns one owner team per domain: `soc-leads` for `detection` and `response`, otherwise `VIBESOAR_CONFIG_OWNER_GROUP` (demo `ciso-office`) with role `approver`. The gate takes one owner approval, step 1. There is no second approver from another group.

## Decision

### PD1 A breach is a ticket of its own: type `data_breach`, prefix `SEC-PDB`

A personal-data breach is a ticket of the new type `data_breach` with the prefix `SEC-PDB` (ADR 0009: one prefix per type, never changed once tickets exist). It is usually the **child** of the incident that revealed it (`parentId`), but it can also stand alone. A breach does not always start in the SOC: a misdirected letter or a mail sent to the wrong client is a breach without any incident.

Why a ticket and not a flag on the incident (see "Decisions for the user", Q1):
- **It has its own owner.** The incident belongs to the SOC; the breach belongs to the DPO of the controller. Queues, assignment and SLA follow the owner.
- **It has its own clock.** GDPR's 72 hours run from awareness of the *personal-data* breach, which can be later than the incident's discovery (EDPB para. 31). One incident can reveal breaches at two controllers (the parent and the subsidiary), each with its own clocks.
- **It reuses everything a ticket has:** row level security, classification and CID masking, the activity feed, watchers, attachments, the reporting obligations per ticket (regimes apply by `ticketTypes`), approvals and the audit trail.
- **It is the register.** The breach register is the list of `data_breach` tickets (PD4). A flag on incidents would leave the stand-alone breaches without a home.

**The workflow `breach`.** The states are `new`, `assessing`, `signed_off`, `notifying` and `closed`, with these transitions:

| From | To | Condition (code) |
|---|---|---|
| `new` | `assessing` | an assignee |
| `assessing` | `signed_off` | a complete assessment (PD2) with the DPO's sign-off (PD3) |
| `signed_off` | `assessing` | the facts changed; the sign-off lapses and is kept in history |
| `signed_off` | `notifying` | at least one obligation applies |
| `signed_off` | `closed` | no obligation applies, and the documentation is complete (PD4) |
| `notifying` | `closed` | every applicable deadline is met or has a recorded reason for the delay, every notice is recorded as sent or dispensed with a reason, and the documentation is complete |

**Classification.** A breach ticket is `confidential` by default. It is `cid` when the assessment names client-identifying data (the existing NFR-07 rules then apply: masked without need-to-know, never in notifications, never in logs).

**Awareness.** The breach ticket carries its own `discoveredAt`: the moment the controller became aware, set by a person with a one-line rationale. Rules in code:
- it is never later than the ticket's creation;
- it is never earlier than the parent incident's `discoveredAt`;
- changing it later is an audited correction with a reason, and a running clock takes the earlier due time, as FT-050's in-flight rule does.

For a processor's report (`SEC-INC-48226`), awareness is when the processor told the controller.

**The controller.** Each breach names one controller from a list in configuration (PD6):
- `example-privatbank-ag` (CH), DPO team `dpo-ch`;
- `eu-subsidiary` (LU), DPO team `dpo-eu`.

The controller decides which regimes can apply and whose DPO signs off. When one event hits both controllers, there are two breach tickets, both children of the same incident.

### PD2 The breach assessment

One assessment per breach ticket, revised in place, with every revision kept (`breach_assessment_revisions`, append-only). The fields follow DSV Art. 15 para. 1 and GDPR Art. 33(3), so the assessment *is* the documentation the authority may ask for:

| Field | Values | Source |
|---|---|---|
| `breachTypes` | `confidentiality`, `integrity`, `availability` (one or more) | FADP Art. 5 let. h, GDPR Art. 4(12) |
| `occurredFrom`, `occurredTo` | times, optional ("if possible") | DSV Art. 15(1)(b) |
| `dataCategories` | closed vocabulary from configuration, for example `contact`, `identification`, `account_financial`, `credentials`, `client_identifying` (CID), `employee_hr`, `health`, `criminal_proceedings`, `special_category`, `social_assistance`, `minors` | DSV Art. 15(1)(c), GDPR Art. 33(3)(a), FADP Art. 5 let. c, GDPR Art. 9 and 10 |
| `subjectCategories` | `clients`, `prospects`, `employees`, `applicants`, `counterparties`, `other` | DSV Art. 15(1)(d), GDPR Art. 33(3)(a) |
| `subjectsApprox`, `recordsApprox` | a number, or a range `{min, max}`, each with `estimate: true` until confirmed | "approximate", both texts |
| `subjectJurisdictions` | `CH`, EU member state codes, `other` | which regimes can apply |
| `processorInvolved` | `null` or the processor's name and the time it notified | FADP Art. 24(3), GDPR Art. 33(2) |
| `dataProtected` | `encrypted_key_safe`, `encrypted_key_exposed`, `pseudonymised`, `none` | FDPIC §1.6, GDPR Art. 34(3)(a) |
| `consequences` | free text (plain language), plus selected likely harms from configuration (`fraud`, `identity_theft`, `phishing_follow_up`, `discrimination`, `reputational`, `financial_loss`, `loss_of_confidentiality_professional_secrecy`) | DSV Art. 15(1)(e), GDPR Art. 33(3)(c) |
| `measures` | measures taken and planned, free text | DSV Art. 15(1)(f), GDPR Art. 33(3)(d) |
| `likelihood`, `severity` | `low`, `medium`, `high` each | the bank's method (below) |
| `riskRating` | `unlikely`, `risk` or `high` | derived, then confirmed by a person |
| `subjectInformationNeeded` | `yes`, `no` or `dispensed`, with the ground (`third_party_interest`, `confidentiality_duty`, `impossible_or_disproportionate`, `public_announcement`, `encrypted`, `risk_no_longer_likely`) | FADP Art. 24(4)–(5), GDPR Art. 34(1), (3) |
| `rationale` | free text, required | the reason the person gives |

**The risk rating is the bank's method, as data.** A matrix in `config/privacy/breach.yaml` maps `likelihood × severity` to a rating, and floors raise it:
- `special_category`, `criminal_proceedings` or `credentials` in the categories: severity at least `medium`;
- `client_identifying` (bank client confidentiality): severity at least `high` in the demo data.

KNOTS shows the suggested rating and the inputs that produced it. The person may set another rating only with a rationale, and a rating *below* the suggestion is part of what the DPO signs off (PD3). The method itself (which matrix, which floors) is the bank's choice. The shipped matrix is a demo example, `validated: false`.

**Suggestions from the graph.** The existing signals give hints, never the answer:
- `credential_theft` suggests `credentials`;
- mail entities on the parent incident suggest `contact`;
- `cid_affected` suggests `client_identifying`;
- `eu_entity_affected` suggests an EU jurisdiction.

The new compliance signals come from the assessment, not from the graph: `personal_data_affected`, `sensitive_data_affected`, `risk_present`, `risk_high`, `controller_ch`, `controller_eu` and `subject_information_needed`. The regime data maps them to criteria (PD5), so a regime's applicability stays data (NFR-13).

**Who assesses.** Anyone who works the breach ticket (its assignment group, PD7) may edit the assessment. Each save is one audit record and one activity entry with the field names and a hash of the rationale, never the values (NFR-06, NFR-07).

### PD3 The DPO's sign-off, and four-eyes on everything that leaves

**Sign-off.** A breach moves to `signed_off` only with an approval of subject `breach_assessment` (the existing `approvals` table), at step `dpo`:
- **Who signs:** an `approver` who is a member of the controller's DPO team (`dpo-ch` or `dpo-eu`), through a step of the new scope `group` that names that team (PD7). The sign-off covers the whole assessment, the risk evaluation (`likelihood`, `severity`, `riskRating` and its rationale) included. There is no separate risk sign-off.
- **The signer is never the assessor** (the last editor of the assessment), the ticket's creator or its requester (NFR-05, the rule of G4).
- **What is signed:** the approval binds to the assessment revision and its hash. A later edit invalidates it, as ADR 0017 binds approvals to content hashes.
- **Rejection:** a rejection returns the breach to `assessing` with the note.

**Authority notifications.** An authority notification is drafted in KNOTS from the assessment. Its draft is **stored** (`breach_drafts`, text and hash), unlike today's `createReportDraft`, because four-eyes needs something fixed to approve. The steps:
- A person who works the ticket writes the draft.
- The same group-scoped `approver` of the controller's DPO team, who did not write it, approves it (approval subject `breach_draft`, bound to the draft's hash).
- Only then does `createReportSubmission` accept a submission for a regime of the privacy family (PD5). A submission without an approved draft is refused with `409 draft_not_approved`.
- The person submits through the authority's own channel, outside KNOTS (the FDPIC's DataBreach portal, the CNPD's form), and records the time and the authority's reference or confirmation number.
- **KNOTS never submits** (`packages/compliance/README.md`; NFR-02).

**Data-subject notices.** A notice is drafted in KNOTS from a template of `config/privacy/breach.yaml`. The template's required sections are checked in code against DSV Art. 15(3) and GDPR Art. 34(2):
- the type of breach;
- the likely consequences;
- the measures taken, and what the person can do;
- a contact.

A notice missing a section cannot be approved (`notice_section_missing`). Its four-eyes is the same as for an authority draft: the author writes it and a group-scoped `approver` of the controller's DPO team approves it (subject `breach_notice`). Sending happens outside KNOTS, through the bank's client-communication channel. KNOTS records:
- the channel (`letter`, `e_banking_message`, `email`, `public_announcement`);
- the number of recipients;
- the time;
- who confirmed it;
- the reference of the mailing.

**The recipient list never enters KNOTS.** It is personal data of exactly the people at risk, and KNOTS needs only the count (data minimisation). See Q3 for the alternative of sending through a connector.

**Drafts carry no more personal data than needed.** They contain categories, counts and measures, never names, account numbers or CID. A reason: an FDPIC report can become an official document under the Freedom of Information Act (FDPIC §1.7). The CID removal of today's drafts stays (`cidRemoved`), and a draft that still matches a CID pattern after removal is refused.

### PD4 The breach register

**The register is a view.** It is the list of `data_breach` tickets with their assessment, decisions, deadlines, submissions and notices. Every breach is in it, whether it was reported or not (GDPR Art. 33(5) as the EDPB reads it; DSV Art. 15(4) as the bank's policy).
- **Readers:** the members of the DPO team of each controller, for that controller's breaches (`breach.register_read` with scope `work`, PD7), and `auditor` (read only, CID masked). Never `platform_admin` (NFR-04). Other approvers see nothing: no breach is in their teams. Every read of a register page or export is one sensitive-read audit record.
- **Export:** JSON lines and CSV, for the DPO and internal audit. It contains the fields of PD2 (categories, counts, rating, decisions, deadlines met or missed with the reason, references), never the free-text rationale of a `cid` breach without need-to-know. Each export is one audit record with its hash.
- **Closing needs complete documentation.** A breach closes only when its documentation is complete. This is a code check, refusing with `documentation_incomplete` and naming the missing parts. Complete means:
  - the facts (`breachTypes`, the times if known, the categories, the counts);
  - the effects (`consequences`, `riskRating` with `rationale`);
  - the remedial action (`measures`).

  These are GDPR Art. 33(5) and DSV Art. 15(4).
- **Retention.** Breach tickets and their documentation are kept for the retention in `config/privacy/breach.yaml`, default **10 years** (NFR-06's default; above DSV Art. 15(4)'s minimum of two years; the GDPR sets none). A guardrail refuses less than two years. Deletion after retention is a later issue (not in this run): until then nothing is deleted.

### PD5 Three regimes as data, in the `compliance` domain

Three new regime documents, in the existing format, are added to `config/compliance/` as **version 2** of the `compliance` domain, through its life cycle with the compliance owner's approval. Version 1 (today's three regimes) stays byte for byte: the golden snapshot `compliance-2026-11.snapshot` does not change. Each new regime has `ticketTypes: [data_breach]` and `validated: false`.

| Regime | Authority | Applies when (suggested) | Deadlines |
|---|---|---|---|
| `fadp-art24` | FDPIC | `controller_ch` and `risk_high` | `report`: **target**, 72 h after `discovered` (demo choice, see below). `follow_up`: **target**, 14 days after the previous submission. `subjects`: **target**, 72 h after `classified`, only when `subject_information_needed` |
| `gdpr-art33` | the subsidiary's lead authority (CNPD in the demo) | `controller_eu` and `risk_present` | `notification`: **statutory**, 72 h after `discovered`. `follow_up`: **target**, 14 days after the previous submission |
| `gdpr-art34` | the data subjects (no authority) | `controller_eu`, `risk_high`, `subject_information_needed` | `communication`: **target**, 72 h after `classified` |

**Statutory and target deadlines are different things.** A new field `kind` on `DeadlineRule` separates them (a contract change, default `statutory`, so the existing regimes are unchanged):
- `statutory`: the law's number. GDPR Art. 33(1)'s 72 hours is the only one here.
- `target`: the bank's reading of "as quickly as possible" or "without undue delay".

The UI labels the two differently ("legal deadline" and "bank target"), and the deadline overview sorts by both.

**Why 72 hours as the FADP target in the demo:** it equals the subsidiary's statutory GDPR clock and FINMA's full report (`finma`, 72 h after discovery). A bank that reports both regimes then has one rhythm. The law asks for "as quickly as possible", and the FDPIC expects no waiting for lengthy investigations (§1.3). So the bank may well choose a shorter target, and that choice is a version of the document with the compliance owner's approval.

**A late GDPR notification needs its reasons.** For a `statutory` rule submitted after its due time, `createReportSubmission` requires `delayReason` (GDPR Art. 33(1), second sentence). The reason is stored with the submission and shown in the register.

**Not applicable is a decision too.** "Unlikely to result in a risk" (GDPR) or "no high risk" (FADP) is recorded through `decideReportingAssessment` with its rationale, like every other regime. The breach stays in the register (PD4).

**Phases.** `follow_up` rules carry DSV Art. 15(2) and GDPR Art. 33(4). A follow-up submission needs an earlier one (the existing `previous_submission_missing`).

**Guardrails for this family** (code, `vibesoar_compliance.config.guardrails`, new codes):
- **CMP6:** a regime whose `ticketTypes` include `data_breach` has at least one deadline from `discovered`.
- **CMP7:** a `statutory` rule is never longer than its legal source allows. Each statutory rule names its source in `notes` and its ceiling in the data, and the shipped `gdpr-art33` has `notification ≤ 72 h`.
- **CMP8:** a `target` rule is never longer than 30 days.

CMP2 (every clock runs from awareness) is unchanged, and the anchors are the existing three.

### PD6 The `privacy` configuration domain

New, under ADR 0017, with its full life cycle: safe reader, strict schema, guardrails in code, a suite in content, sync, deploy to TEST with a justification, impact, owner approval bound to the hashes, four-eyes promotion, degraded state, bounded rollback, break-glass, and loading with verification.

```
config/privacy/
  breach.yaml        controllers, DPO teams, vocabularies, the risk method, notice templates, retention
  tests/*.yaml       the suite: assessments and the rating, regimes suggested, templates complete
```

- **The owner** is `ciso-office` (Q6, decided by the user), through the existing setting `VIBESOAR_CONFIG_OWNER_GROUP` (demo `ciso-office`, approving role `approver`). `owner_for` already gives this owner to every domain without its own setting, so no new setting is needed. The owner approves every change: the documents are the bank's reading of the law, as for `compliance`.
- **The DPO has no veto on the method.** ADR 0017's gate takes one owner approval from one owner team (Context, item 7). It has no place for a second, group-scoped approval by the DPO team. So `ciso-office` approves the risk matrix, the floors and the notice templates, and two platform admins promote them. The DPO's judgment enters only as the author's input and as review outside the gate. The guardrails PRV1 to PRV6 hold whatever the owner approves. This is the user's decision. A second owner approval by the DPO team would need a change to ADR 0017's gate; it is not in this run.
- **Version 1** is the shipped baseline. No behaviour exists yet to be equivalent to, and no existing ticket type reads the domain.
- **Guardrails in code** (PRV1 to PRV6), each refusing with a reason code:
  - **PRV1:** every controller names a DPO team and a jurisdiction (`CH` or an EU member state).
  - **PRV2:** the risk matrix covers every `likelihood × severity` pair.
  - **PRV3:** the floors only raise.
  - **PRV4:** every notice template has the four required sections.
  - **PRV5:** retention is at least two years.
  - **PRV6:** the vocabularies keep `client_identifying`, `special_category`, `criminal_proceedings` and `credentials`; they may add entries, never remove these.
- **Failing closed.** A `privacy` version that cannot load stops only the breach routes (the FT-093 amendment: `privacy_config_unavailable`, `/readyz` degraded with the domain named). Every other route keeps working (NFR-12).

### PD7 Who does what: two teams, `approver` bound to its group, a step scope

- **No new role** (Q5, decided by the user). The members of the DPO teams hold the existing business role `approver`. Every decision they make needs step-up MFA, as for every `approver` (`activation.yaml`, `stepUp`).
- **Two DPO teams with a queue:** `dpo-ch` and `dpo-eu`. They are assignment groups (capability `ticketing`; a new team topic `data_protection` for the sidebar, a contract change of `Topic`) and IdP groups of the same name, as every team is (ADR 0017 C12).
- **A new approval step scope, `group`** (`{ roles: [approver], scope: group, group: dpo-ch }`). Only a person who holds one of the step's roles and is a member of the named group fits it. Today's scopes cannot name a specific team. The insider-case reveal (ADR 0029) needs the same scope, so it is built once (AN-010) and reused (AN-020).
- **The breach steps, per controller,** in `approvals.yaml` (content): `breaches.<controller>.assessment`, `.draft` and `.notice`, each one `group` step naming the controller's DPO team. The sign-off of the assessment (the risk evaluation included), the drafts and the notices are all decided by that group-scoped `approver`. If the active `rbac` version has no steps for a breach's controller, or names a group other than that controller's DPO team in `privacy`, every breach decision is refused with `breach_steps_mismatch` (fail closed).
- **The known consequence.** `approver` decides globally today (Context, item 6). A DPO who holds `approver` would, without a guard, fit the `medium`, `high` and `critical` action-run steps, the blast-radius step, JIT access sessions, joiners, service requests, security exceptions and the second step of access requests, and could reclassify. The `group` scope alone does not stop this: it narrows the breach steps, not the others.
- **The guard: group-bound approvers** (a floor in code, AN-010). `approvals.yaml` lists bound groups (`groupBoundApprovers: [dpo-ch, dpo-eu]` in the demo version). For an `approver` who is a member of a bound group:
  - they fit only `group` steps that name one of their bound groups;
  - every other step (scopes `any`, `assignment_group`, `data_owner`, `assigned`), every action-run, blast-radius and access-session step, and the actions `action_run.decide`, `access_session.decide`, `ticket.decide` and `ticket.reclassify_decide` outside their group's steps, are denied with `approver_group_bound`;
  - this holds whatever other team the person is in: the bound group wins;
  - the guard only removes rights. It never grants what `approver` lacks.

  A guardrail refuses an `rbac` version in which a `group` step whose roles include `approver` names a group that is not bound (`group_step_not_bound`). So the DPO steps never come with global `approver` rights. Removing a group from the list is a gain: the impact report shows it, and it needs the owner approval.

  Not affected: owner approvals of configuration versions. `owner_for` decides them by owner team (ADR 0017), not by approval steps. A `dpo-ch` approver therefore approves versions of the `insider` domain (ADR 0029 Q4) and of no other domain.
- **Working a breach.** `approver` has no work rights on tickets. The next `rbac` version gives them for one type only, through a new per-type rule `workByTicketType` next to `readByTicketType` (a schema change): `approver: { workByTicketType: { data_breach: work } }`. It grants `ticket.read`, `ticket.watch`, `ticket.comment`, `ticket.update`, `ticket.transition` and `ticket.assign` on `data_breach` tickets of the person's own teams, and the breach actions (`breach.assess`, `breach.draft`, `breach.notice`, `breach.register_read`, `breach.register_export`) with scope `work`. A guardrail keeps `workByTicketType` at `work` or narrower. Other approvers have no breach ticket in their teams, so they gain nothing in practice; the impact report lists the change.
- **The parent incident.** A DPO who works a breach reads its parent incident read-only, with CID masked (a new read scope `breach_parent`). No comment, no action, no signals, no other ticket type.
- **RBAC as content.** The rules for `data_breach`, the bound groups and the breach steps arrive as the next `rbac` version through its life cycle (owner `ciso-office`). Until that version is promoted, no one reads or creates a `data_breach` ticket: deny by default (NFR-04). The demo reset promotes it, as it stages C14 for the HR topic.
- **Who opens a breach:**
  - anyone who works the parent incident, with "Possible personal-data breach" on the incident;
  - a member of a DPO team named in `privacy`, stand-alone or from any ticket they can read.

  The SOC analyst who opens it continues to see the breach ticket's existence and state on the incident, but reads the breach itself only if they are in its assignment group or named on it (the existing involvement rule).

### PD7 amendment (AN-046, the user's decision of 2026-11-20): `cid` for `dpo-eu`

AN-011 and AN-015 found that nobody held `cid.reveal` on a `data_breach` ticket, so the EU subsidiary's DPOs could not assess the client-identifying breach of SEC-INC-48226. The user decided: `dpo-eu` gets `cid` clearance and `cid.reveal` on its own breach tickets. Nothing else was decided, so nothing else changes.

- **The realm** gives the two `dpo-eu` people `clearance: cid`. `dpo-ch` stays `confidential`: no Swiss breach of the demo holds CID.
- **The reveal is content.** A per-type rule `revealByTicketType` (next to `readByTicketType` and `workByTicketType`): `approver: { revealByTicketType: { data_breach: work } }` in the analyst `rbac` version. It needs the role's `workByTicketType` of the same type, so the floor of PD7 applies: only a member of a bound group, on the breaches of its own DPO team, and only with `cid` clearance. Guardrails refuse it for any other type, wider than `work`, without the work rule, or for a kind that works no ticket. Every read that shows the CID unmasked is a sensitive-read record that says so (`cidRevealed`, NFR-06).
- **The limit is code, and only for bound approvers.** A bound approver's `cid` counts only on the ticket types its role reveals per type. On every other ticket it is held at `confidential`, and its general `cid.reveal` never applies (`approver_group_bound`), so the parent incident stays masked, as this section says. Row level security gets the widest of these (`cid` for a DPO who reveals breaches); the engine keeps the per-ticket limit. General approvers and data owners keep their clearance as before: the issue first read "the `cid` clearance ceiling admits `approver` only inside a bound group", but no such ceiling existed, and a general one would have taken the shipped data-owner flows on `cid` items away (no `cid` downgrade could be decided any more). Nobody decided that, so it is not built.
- **A breach stays in its controller's DPO team.** `assignTicket` refuses moving a `data_breach` to another group (409 `breach_team_fixed`), whoever asks: the team is who reveals its CID.
- **Who gains.** The impact report of the analyst version lists the reveal for exactly the two `dpo-eu` people; the owner team (`sbrunner`) gains nothing. A Keycloak that imported the realm before needs recreating.

### PD8 Events, audit and activity

Every mutating route writes one audit record and one activity entry (definition of done). The events are:
- `breach.created`
- `breach.assessed`, with field names, the rating and the rationale hash
- `breach.signed_off` and `breach.sign_off_rejected`
- `breach.draft_created` and `breach.draft_approved`, with the draft hash
- `breach.notice_approved` and `breach.notice_recorded`, with the count and the channel, never recipients
- `breach.closed`
- `breach.register_exported`

The existing `reporting.*` events stay as they are. Payloads never carry free text, names or CID: hashes, enums and counts only.

### PD9 The demo

Fictional, as every story: `.example` domains, documentation IP ranges, the demo people.

1. **`SEC-PDB-<n>` from `SEC-INC-48213`** (controller `example-privatbank-ag`).
   - **The facts:** the stealer took Jana Meier's browser credentials and session cookies, and the mailbox was reachable with them until the sessions were revoked.
   - **The assessment:** contact data and invoices with IBANs of about 350 persons (suppliers' contacts, colleagues); categories `contact`, `account_financial`, `credentials`; no CID; risk `high` (follow-up phishing and invoice fraud).
   - **What follows:** a DPO of `dpo-ch` signs off, someone other than the assessor. The FADP report draft is approved four-eyes and recorded with an FDPIC reference (fictional). A notice to the persons concerned is approved and recorded as sent, 350 letters.
   - **To check at implementation:** whether a `MailItemsAccessed` event can be added to the 48213 story without breaking LV-011's coherence checks. If not, the fact lives only in the breach ticket.
2. **`SEC-PDB-<n>` from `SEC-INC-48226`** (controller `eu-subsidiary`).
   - **The facts:** the processor reported the exfiltrated print spool files on 10-29. That report is the awareness time, so the GDPR 72-hour clock runs from it.
   - **The assessment:** client correspondence of about 140 clients of the subsidiary; risk `high`.
   - **What follows:** the Art. 33 notification to the CNPD (fictional reference) is recorded within 72 hours, and the Art. 34 communication by letter.
3. **A stand-alone `SEC-PDB-<n>`: a statement mailed to the wrong client** (one person, `account_financial`, the recipient confirmed deletion). Risk `unlikely` to `risk`: documented, no FDPIC report. It is in the register: the Art. 33(5) / DSV Art. 15(4) path.

The numbers are free numbers of the shared sequence, chosen at implementation.

## Consequences

- The DPO gets a queue, a register and the clocks, inside the same tool the SOC uses, without seeing SOC data they do not need.
- The difference between "the law's 72 hours" and "our target" is visible on every deadline, which is what internal audit asks first.
- One incident can create several breach tickets and several obligations (FINMA, ISG and DORA on the incident; FADP and GDPR on the breaches). The deadline overview shows them all, earliest first.
- Two new IdP groups whose members hold `approver`, the step scope `group`, the group-bound guard on `approver`, a per-type work rule, a new team topic, a new ticket type with a new workflow, a new configuration domain, a contract field on deadline rules, and new demo people (two DPOs and their deputies). The realm and the RBAC content change through their life cycles.
- No new role. The price is the guard: `approver` decides globally today, so the bound-group floor is what keeps a DPO from approving action runs, JIT sessions or requests. It is code with its own tests (AN-010).
- `ciso-office` owns the risk method and the notice templates. The DPO has no veto on them (PD6), by the user's decision.
- KNOTS holds categories and counts of the people affected, never the lists. A bank that wants KNOTS to send the notices needs a mail connector and a DPIA of its own (Q3).

## Alternatives

- **A flag and a panel on the incident** (`personalDataBreach: true`). Rejected for the reasons in PD1: owner, clock and register. It is option B of Q1.
- **Breach as a record, not a ticket** (like `SUP-<n>`). Rejected: it would rebuild the activity feed, classification, row level security, obligations and approvals that tickets already have.
- **Regimes in code.** Rejected by NFR-13.
- **Hard 72 hours for the FADP.** Rejected: the FADP has no such number. A hard rule would overstate the law. A target in data, labelled as such, does not.
- **A new role `privacy_officer`** (Q5 A, the draft's recommendation). Not chosen by the user: the DPO teams use `approver`, bound to their own steps by the guard of PD7. The guard gives the same least privilege for decisions without a new role in the realm.

## Decisions for the user

| # | Decision | Options | Recommendation | Decision of the user |
|---|---|---|---|---|
| Q1 | How a breach is modelled | **A** a new ticket type `data_breach` (`SEC-PDB`), child of the incident or stand-alone. **B** a flag and a breach panel on the incident. **C** a record `PDB-<n>` linked to tickets, without a ticket type. | **A.** Own owner (the DPO), own clock (awareness of the personal-data breach), own register entry, and the stand-alone breaches have a home. It reuses everything a ticket has. The prefix can never change once used (ADR 0009), so decide it now: `SEC-PDB`. | Decided by the user 2026-11-16: **A**, `data_breach`, prefix `SEC-PDB` (recommended). |
| Q2 | The FADP "as quickly as possible" target in the demo data | **A** 72 h after awareness (equal to GDPR and FINMA's full report). **B** 24 h (equal to FINMA's and ISG's initial report). **C** no target, only "as quickly as possible" shown, with the time since awareness. | **A**, labelled `target`, not `statutory`, and configurable by the compliance owner. One rhythm with the subsidiary and FINMA. B is defensible too; C gives no overdue signal, which internal audit would miss. | Decided by the user 2026-11-16: **A**, 72 h after awareness, labelled `target`, configurable (recommended). |
| Q3 | Data-subject notices | **A** drafted, approved four-eyes and recorded in KNOTS; sent outside KNOTS; only counts and the mailing reference in KNOTS. **B** as A, plus sending through a mail connector with the recipient list imported. **C** tracked only (a checkbox and a date), no drafting. | **A.** The notice's text is the part that needs four-eyes and the legal checklist (DSV Art. 15(3), GDPR Art. 34(2)). The recipient list is the personal data of exactly the people at risk, and KNOTS does not need it (data minimisation, NFR-02). B would need its own DPIA and a mail connector the bank's client-communication team owns. | Decided by the user 2026-11-16: **A**, drafted and approved four-eyes in KNOTS, sent outside, only counts and the mailing reference kept (recommended). |
| Q4 | Authority notifications | **A** drafted, stored and approved four-eyes in KNOTS; the person submits on the authority's portal and records the reference. **B** tracked only (submission time and reference), drafts as today (not stored, no approval). | **A.** The user asked for four-eyes on notifications. An approval needs a fixed, hashed draft. KNOTS still never submits. | Decided by the user 2026-11-16: **A**, drafted, hashed and approved four-eyes in KNOTS; a person submits and records the reference (recommended). |
| Q5 | Who signs off and approves | **A** a new role `privacy_officer` in the controller's DPO team (`dpo-ch`, `dpo-eu`). **B** the `approver` role, limited by the new `group` step scope. **C** the `compliance-office` (FT-050's open owner proposal). | **A.** A DPO must not decide action runs or access sessions, which `approver` does globally. Two teams, because the subsidiary's DPO decides for the subsidiary. | Decided by the user 2026-11-16: **B**. The DPO team members (`dpo-ch`, `dpo-eu`) hold `approver`; a breach step names their group (scope `group`). The same group-scoped approver signs off the assessment, the risk evaluation included, and approves drafts and notices. Consequence: `approver` decides action runs and access sessions globally today, so the group-bound guard of PD7 is a floor in code: a member of a bound group decides only `group` steps naming that group (tests in AN-010). |
| Q6 | Owner of the `privacy` configuration domain | **A** the DPO team `dpo-ch` (setting `VIBESOAR_CONFIG_PRIVACY_OWNER_GROUP`). **B** `ciso-office`. **C** the compliance owner. | **A.** The risk method and the notice templates are the DPO's judgment. The regimes themselves stay in `compliance` with its owner. | Decided by the user 2026-11-16: **B**, `ciso-office` owns `privacy` (`VIBESOAR_CONFIG_OWNER_GROUP`, no new setting). The gate has one owner approval, so the DPO has no veto on the risk method or the templates (PD6). |
| Q7 | Unreported breaches in the register | **A** every breach, reported or not, kept 10 years. **B** only reported breaches under the FADP, every breach for the subsidiary. | **A.** GDPR Art. 33(5) requires it for the subsidiary (EDPB paras. 121 to 124). The Swiss text is ambiguous; one rule for both is simpler to audit, and the FDPIC accepts voluntary reports. | Decided by the user 2026-11-16: **A**, every breach in the register, reported or not, kept 10 years (recommended). |
