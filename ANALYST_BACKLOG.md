# KNOTS analyst backlog: personal-data breaches, insider risk cases, CTI over STIX and TAXII

Twelfth backlog, after `docs/history/features/FEATURES_BACKLOG.md`, alongside `PROMOTION_BACKLOG.md`. `CLAUDE.md`, the NFRs, the earlier backlogs and ADRs still apply. Where this file disagrees with them, this file wins. Run state lives in `ANALYST_PROGRESS.md`. The design is in three ADRs, drafted with this backlog and proposed to the user: `docs/adr/0028-personal-data-breach-handling.md`, `0029-insider-risk-cases.md` and `0030-cti-through-stix-and-taxii.md` (drafts in `var/orchestration/drafts/analyst/`). The user answered their decisions on 2026-11-16 (`var/orchestration/drafts/DECISIONS-2026-11-16.md`); the drafts and this backlog follow those answers.

What the user asked for (2026-11-15), in this order, and what this backlog makes of it:

| User's words | Issue |
|---|---|
| "Personal-data breach handling": data-protection reporting regimes as data (NFR-13): Swiss revFADP Art. 24 to the FDPIC "as soon as possible" when high risk; for the EU subsidiary GDPR Art. 33 (72 h), Art. 34 (inform data subjects when high risk), Art. 33(5) (document every breach) | AN-011 |
| "a breach assessment on the incident (personal data categories, approximate number of people affected, risk rating, DPO sign-off)" | AN-010, AN-012, AN-013, AN-014 |
| "a breach register, the authority notifications and the data-subject notices with four-eyes" | AN-013, AN-014 |
| "the credential stealer in SEC-INC-48213 had access to mail, so it may be a personal-data breach" | AN-015 |
| "Insider threat (InTP) cases … a case type with strict need-to-know (the SOC sees a case exists, not who it is about)" | AN-020, AN-022, AN-023, AN-025 |
| "the subject pseudonymised, revealed only by four-eyes with HR and Legal as named roles" | AN-020, AN-022, AN-025 |
| "legal hold on evidence" | AN-024 |
| "a guardrail for Swiss employee law … a case opens only from a specific trigger, never from blanket UEBA watching, and records the trigger" | AN-021, AN-022, AN-023 |
| builds on the Insider Risk team, the DLP story `SEC-INC-48198` and UEBA | AN-023, AN-026 |
| "CTI through STIX 2.1 / TAXII 2.1": a product-neutral connector kind that consumes and publishes | AN-030, AN-032 |
| "indicators into detections and the entity graph" | AN-032 |
| "sightings from KNOTS incidents back to the CTI platform" | AN-034 |
| "advisories gaining a CTI source" | AN-033 |
| "a TAXII 2.1 mock in the mock world for tests and the default demo" | AN-031 |
| "OpenCTI Community Edition as the real product option in the demo stack, under ADR 0026 … EE stays switched off" | AN-035 |
| The run's proof | AN-090 |

Not in this run, by the user's decision or the ADRs' recommendation:

- **MISP:** its core is AGPL-3.0, so it is out under ADR 0026 I3, unless the user and Legal decide otherwise.
- **OpenCTI Enterprise Edition features:** SSO into OpenCTI's UI, among others. Each needs a signed Filigran agreement on premises (ADR 0030 CT8).
- **Sending data-subject notices from KNOTS, or importing recipient lists:** ADR 0028 Q3 option B. KNOTS drafts, approves and records; the bank's client communication sends.
- **Submitting to the FDPIC's or an EU authority's portal automatically:** KNOTS never submits (`packages/compliance/README.md`).
- **Deleting breach documentation after its retention:** 10 years in the demo data. A later issue.
- **Connector actions for external legal holds** (Exchange litigation hold, OneDrive, device image): ADR 0029 Q8 option B. This run tracks them as hold tasks.
- **A country check for the EU subsidiary's insider cases** (ADR 0029 Q5, decided B): the demo enables them with the Swiss rules. The national rules under GDPR Art. 88 (for example a German works agreement under §87(1) Nr. 6 BetrVG) are not verified. The runbook and the threat model warn that a production use needs that country's check first (AN-090).
- **A ruling on whether KNOTS Simple UEBA's hourly scoring and its HR factor are lawful** (ADR 0029 Q7, decided A): the bank's Legal, DPO and employee representatives decide. The legal check of 2026-11-16 (ADR 0029, Context; research, not legal advice) found that no contract clause can make it lawful and listed the conditions under which it is defensible. AN-090 records the risk in the threat model and the runbook.
- **A DPO veto on the `privacy` domain** (ADR 0028 Q6, decided B): `ciso-office` owns it, and ADR 0017's gate has one owner approval. A second, group-scoped owner approval would change ADR 0017; not in this run.
- **OpenCTI merged before Legal's answer** (ADR 0030 Q1 and Q2): the merge of AN-035 waits for it. The local development-and-testing trial the user directed on 2026-11-16 ran on a developer PC, nothing merged; its results are internal (ADR 0030 CT8).
- **Importing Sigma, YARA or Snort indicators as detection rules, and automatic sightings:** ADR 0030 Alternatives.
- **Setting `validated: true`** on any regime, risk method or insider guardrail: that is the bank's DPO and Legal, never this run.

## 0. How the run works

As in the FEATURES run (`docs/history/features/FEATURES_BACKLOG.md` section 0, `scripts/orchestration/README.md`, `scripts/orchestration/AGENT_BRIEF.md`, `var/orchestration/briefs/rules.md`):

- one worktree and one agent per issue (`.worktrees/<branch>`, branch `vs-<id>-<short-name>`, for example `vs-an013-breach-api`);
- **at most 4 agents at a time**; at most one slot stack (Docker) at a time on this PC;
- merges one at a time through `scripts/orchestration/mergequeue.sh`; at most 3 attempts per issue;
- push only to `origin` and to the bare repository on knots-test, never a force push; knots-prod only with the user's OK;
- never weaken a test, an acceptance criterion or a security rule;
- no real names, customers or credentials: `.example` domains, documentation IP ranges, and the demo people of `vibesoar_db.seed.demo.org` or new fictional ones;
- agents never touch a stack they did not start, never the `vibesoar-*` containers, never the `vibesoar` database.

The run starts when the FEATURES run is closed (FT-090 merged).

**Legal texts.** The ADRs cite the official texts (fedlex.admin.ch, eur-lex.europa.eu, the FDPIC, the EDPB, SECO, OASIS, FIRST). An agent that writes a legal statement into code comments, data `notes` or a README quotes the ADR's reading and its source, and does not paraphrase further. Every new regime, risk method and insider guardrail ships with `validated: false` and the "Decision support, not legal advice" banner.

**Frozen paths.** These are frozen unless an issue owns them:
- contracts (`packages/contracts*`) and migrations;
- the API kernel and the policy (`packages/policy`);
- the connector SDK's kinds and plan (`packages/connector-sdk/src/vibesoar_connector_sdk/kinds/`, `plan.py`);
- the existing regime files and the compliance golden snapshot (`packages/compliance/tests/golden/compliance-2026-11.snapshot`);
- the golden wire logs (`packages/connectors-mock/tests/remote/golden/`);
- the existing demo stories (`packages/demo-stories/src/vibesoar_demo_stories/stories/`);
- the Keycloak realm (`infra/keycloak/`);
- `infra/docker-compose.yml` and `licenses-allowlist.toml`.

A needed change goes into the agent's report under "Contract change needed", as an exact diff; the orchestrator applies it as a `[CONTRACT]` commit on the agent's branch. Issues in one wave that each change contracts regenerate `openapi.json` and `packages/contracts-ts`: the orchestrator merges them one at a time and regenerates on the next branch.

**Migration numbers.** The latest migration on `main` is `0046_outbox_system_login_path.py` (2026-11-16). Each migration takes the next free number when its issue starts; at merge the orchestrator sets `down_revision` to the head at that moment.

**Configuration as content (ADR 0017).** Two new domains, `privacy` (AN-012) and `insider` (AN-021), follow ADR 0017's life cycle exactly:
- a safe YAML reader, a strict schema, guardrails in code, a suite in content;
- sync, deploy to TEST with a justification, impact, owner approval bound to the hashes, four-eyes promotion;
- degraded, bounded rollback, break-glass;
- loading with verification in every process;
- failing closed only for the domain's own routes (the FT-093 amendment).

Their version 1 is the shipped baseline. New content in existing domains arrives as a **new version** through that domain's life cycle; version 1 of every existing domain stays byte for byte. The new content is:
- the regimes in `compliance` (AN-011);
- the RBAC rules for the new types and roles in `rbac` (AN-010, AN-020);
- `cti.yaml` and the detection rule in `detection` (AN-032);
- the `taxii-cti` instance in `connectors` (AN-032).

The demo reset promotes these versions with the demo operators' approvals, as it stages C14 today.

**Deny by default for the new types.** `data_breach` and `insider_case` tickets are readable and creatable by nobody until the `rbac` version that names them is promoted (NFR-04). Tests prove it.

**The demo keeps working.** `make demo-reset`, `make demo-play` (0 failed), `make demo-showcase` and `e2e/operators/` pass at the end of the run (AN-090). An issue that changes what the demo shows says so under "e2e change needed", and AN-090 restores the demo. Known changes:
- ADR 0029 Q6 (decided A) changes spec 20: its step 3 opens a "possible account compromise" incident for SOC L2, never an insider case (AN-023);
- ADR 0029 IR9 changes the `SEC-INC-48198` story;
- ADR 0028 PD9 may add an event to the `SEC-INC-48213` story.

**Stop and ask.** The run stops for the user at:

1. **The three ADRs, before anything else** (AN-001). The user answered every "Decisions for the user" on 2026-11-16; the drafts carry the answers and stay Proposed until AN-001 records the acceptance. No issue of a feature starts before its ADR is accepted:
   - AN-010 to AN-015 wait for ADR 0028;
   - AN-020 to AN-026 wait for ADR 0029;
   - AN-030 to AN-034 and AN-036 wait for ADR 0030. AN-035 also waits for Legal's answer (stop point 2); nothing else of ADR 0030 does.

   The features may be accepted at different times.
2. **AN-035 before anything else of it:**
   - Legal's answer on the EE code in the OpenCTI image (ADR 0030 Q1 and Q2, decided: ask Legal first), with the two further questions of CT8 (the EE test-results disclosure clause; reporting a security finding to Filigran). Until Legal answers yes, AN-035's step 2 does not start, no tracked file names an OpenCTI image, and nothing of it is merged. AN-030 to AN-034 and AN-036 start without it, against the mock;
   - the list of images with version, digest, main program, licence and size, and the hardware: the spike of 2026-11-16 produced both (ADR 0030 CT8); AN-035 confirms them for the images it pins.

   Valkey and versitygw worked in the spike, so SeaweedFS is not needed. If either fails in AN-035's longer runs, AN-035 stops and reports. OpenCTI then becomes a documented integration only (Q1 option C). The same holds if Legal says no.
3. **AN-022:** if a path that names the subject of a case cannot be pseudonymised, the agent reports the path and the options before building around it. One example: Bronze raw rows readable with `bronze.raw_read`.
4. **AN-011:** if the regimes need more than ADR 0028 PD5 gives (the deadline `kind`, the assessment signals), the agent reports before a second contract change.
5. **AN-015 and AN-026:** if a change to an existing story (`SEC-INC-48213`, `SEC-INC-48198`, `SEC-INC-48226`) breaks LV-011's coherence checks, the agent reports and keeps the fact in the new ticket only.

**Isolated stacks.** Slot k uses:
- compose project `knots-an-k`;
- `E2E_IMAGE_TAG=an-k`;
- env file `var/isolated-an-k.env`;
- the GAPS ports shifted by (70 + k) × 100, so they never collide with a slot of an earlier run (`e2e/stack/README.md`, "The isolated stack").

| Slot | Issue | Why it needs a stack |
| --- | --- | --- |
| 1 | AN-035 | OpenCTI CE with OpenSearch, Valkey, RabbitMQ and versitygw (about 3.4 GiB in the spike); the worker reads and publishes over TAXII |
| 2 | AN-090 | the run's proof: live reset, the full e2e suite, `demo-play`, `demo-showcase`, `vs-audit verify` |

An issue whose spec must pass live before merge asks the orchestrator for slot 2 between proofs. One slot stack runs at a time.

## 1. Waves

| Wave | Issues | Starts |
| --- | --- | --- |
| A0 | AN-001 | now: the user's decisions on the three ADRs |
| A1 | AN-010, AN-020, AN-030, AN-031 | per feature, when its ADR is accepted; AN-020 starts when AN-010 is merged (it builds on the `group` scope); contracts merged in the order AN-030, AN-010, AN-020 (changed 2026-11-17: AN-030 was ready first) |
| A2 | AN-011, AN-012, AN-021, AN-024, AN-032 | as A1 slots free, in this order: AN-012, AN-021, AN-032, AN-011, AN-024 |
| A3 | AN-013, AN-022, AN-033, AN-034, AN-035 | AN-013 after AN-011 and AN-012; AN-022 after AN-021 and AN-024; AN-033 and AN-034 after AN-032; AN-035 after Legal's yes and AN-032 (stop point 2) |
| A4 | AN-014, AN-023, AN-025, AN-036 | AN-014 after AN-013; AN-023 and AN-025 after AN-022 and AN-024; AN-036 after AN-033 and AN-034 |
| A5 | AN-015, AN-026 | after their feature's web issue |
| A5b | AN-040, AN-041, AN-042, AN-043, AN-044 | added 2026-11-19: the follow-ups the run's agents logged; independent of each other |
| A5c | AN-045 to AN-057, AN-065 | added 2026-11-20: the user's decisions of 2026-11-20 and the remaining follow-ups; AN-047 and AN-051 after AN-046 |
| A6 | AN-090 | after everything else is merged |
| A7 | AN-058 to AN-064, AN-066 (after AN-064), AN-067 to AN-069, AN-079, AN-080 (after AN-069), AN-081 (after AN-060) | added 2026-11-23: the open items of AN-090's summary; independent of each other, at most four at a time in this order: AN-058, AN-061, AN-059, AN-062, AN-060, AN-063, AN-064 |
| A8 | AN-070 to AN-078 (AN-078a to AN-078q), AN-082, AN-086 | added 2026-11-23: lint rules (the user's request and decisions of 2026-11-23); AN-070 first, then AN-071 to AN-074; AN-075 after A7 is merged, then AN-076, AN-077 and AN-078 |
| A9 | AN-083 to AN-085, AN-087 to AN-089, AN-091 to AN-113 | added 2026-11-24 (AN-085: 2026-11-25): the follow-ups of AN-079, AN-080 and AN-083; AN-085 runs after AN-083 |

## 2. Issues

### Wave A0

#### AN-001 The three ADRs accepted, with the user's decisions

- **Build:** the user answered the "Decisions for the user" of the three draft ADRs on 2026-11-16 (`DECISIONS-2026-11-16.md`):
  - ADR 0028, Q1 to Q7: the recommendations, except Q5 B (the DPO teams hold `approver`, bound to their own `group` steps) and Q6 B (`ciso-office` owns `privacy`);
  - ADR 0029, Q1 to Q8: the recommendations, except Q1 B (prefix `SEC-ITP`), Q4 B (`dpo-ch` owns `insider`) and Q5 B (EU subsidiary cases enabled with the Swiss rules); Q7 with the legal check of 2026-11-16;
  - ADR 0030, Q1 to Q7: the recommendations, except Q4 B (`where_sighted_refs` = the bank's identity, changed after the OpenCTI spike); Q8 A (revoked indicators follow the source); Q1 and Q2 wait for Legal's answer, which only the merge of AN-035 needs.

  The drafts and this backlog already carry the answers ("Decided by the user 2026-11-16" on each decision; statuses still Proposed). AN-001 sets each status to Accepted when the user accepts the ADR, and moves the files to `docs/adr/`.
- **Owns:** `docs/adr/0028-*.md`, `0029-*.md`, `0030-*.md`, this backlog.
- **Acceptance:** each ADR Accepted with its decisions; `ANALYST_PROGRESS.md` notes the date, the answers and that Legal's answer on OpenCTI is pending.

### Wave A1

#### AN-010 Breach contracts, policy and migration

- **After:** ADR 0028 accepted.
- **Build** (ADR 0028 PD1, PD2, PD3, PD5, PD7):
  - **the ticket type:** `TicketType.DATA_BREACH` with prefix `SEC-PDB` in `TICKET_PREFIX`, and the workflow `breach` (`new`, `assessing`, `signed_off`, `notifying`, `closed`) with its transitions;
  - **the models:** `BreachAssessment` with its revision and hash, `BreachAssessmentUpdate`, `BreachController`, `BreachDraft`, `BreachNotice` (channel, count, time, reference, never recipients), `BreachRegisterEntry` and `BreachRegisterExport`;
  - **compliance:**
    - `DeadlineRule.kind` (`statutory` | `target`, default `statutory`);
    - `Submission.delayReason`;
    - the assessment signals `personal_data_affected`, `sensitive_data_affected`, `risk_present`, `risk_high`, `controller_ch`, `controller_eu`, `subject_information_needed`;
  - **roles and configuration:** no new role (ADR 0028 Q5: the DPO teams hold `approver`); `Topic.DATA_PROTECTION`; `ConfigDomainId.PRIVACY`;
  - **the routes** of AN-013 in `vibesoar_contracts.routes`;
  - **policy:**
    - the approval step scope `group` (`{ roles, scope: group, group }`, `ApproverScope.GROUP`) in the `rbac` schema, compiler and `four_eyes`, built for both features (ADR 0029 reuses it);
    - **the group-bound guard** (ADR 0028 PD7), a floor in code: `groupBoundApprovers` in `approvals.yaml`; an `approver` in a bound group fits only `group` steps naming that group, and is denied (`approver_group_bound`) on every other step, every action-run, blast-radius and access-session step, and `action_run.decide`, `access_session.decide`, `ticket.decide` and `ticket.reclassify_decide` outside those steps; the guardrail `group_step_not_bound` refuses a `group` step with role `approver` whose group is not bound. Owner approvals of configuration (`owner_for`) are not affected;
    - the breach steps per controller (`breaches.<controller>.assessment`, `.draft`, `.notice`);
    - the per-type rule `workByTicketType` (next to `readByTicketType`, never wider than `work`) and the read scope `breach_parent`;
    - the breach actions `breach.assess`, `breach.draft`, `breach.notice`, `breach.register_read`, `breach.register_export`;
    - the approval subjects `breach_assessment`, `breach_draft`, `breach_notice`;
    - the type read rules for `data_breach`;
  - **the next `rbac` content version** for the demo (`config/rbac/`), proposing the new rules: `groupBoundApprovers: [dpo-ch, dpo-eu]`, the breach steps, `approver: { workByTicketType: { data_breach: work } }`, the two DPO teams. The shipped baseline stays version 1 unchanged;
  - **a migration:** the ticket type and the new config domain in their check constraints (`config_domain` is a VARCHAR with a check, FT-040's finding), and `discovered_at` corrections audited.
- **Owns:** `packages/contracts/`, `packages/contracts-ts/` (regenerated), `packages/policy/` (the `rbac` schema, compiler, rules and their tests), `config/rbac/` (the demo version), the new migration, their tests.
- **Acceptance:**
  - `SEC-PDB-…` is accepted only for `data_breach` (test);
  - workflow transitions per ADR 0028 PD1 (tests);
  - the `group` scope refuses a person outside the group, the requester, the creator and the person who filled an earlier step (tests);
  - with baseline version 1, no role reads or creates a `data_breach` ticket (test), and with the demo version an `approver` of `dpo-ch` works one of `dpo-ch` and an `analyst_l1` does not (tests);
  - **the guard** (tests): with the demo version, an `approver` of `dpo-ch` is refused with `approver_group_bound` on a `medium`, a `high` and a `critical` action-run step, the blast-radius step, an access session, a `joiner`, a `service_request`, a `security_exception`, the second step of an `access_request` and a reclassification; the same person decides the sign-off of a `dpo-ch` breach and is refused on a `dpo-eu` breach; the guard holds when the person is also in `soc-l2`; an approver outside a bound group keeps today's rights (the compiled tables of every other role unchanged);
  - a version with a `group` step for `approver` naming an unbound group is refused with `group_step_not_bound` (test);
  - the baseline's compiled tables still equal the golden snapshot `policy-2026-11.json` (test);
  - `DeadlineRule.kind` defaults to `statutory`, and the compliance golden snapshot is unchanged;
  - `make check`.

#### AN-020 Insider case contracts, policy and migration

- **After:** ADR 0029 accepted; merged after AN-010 (it reuses the `group` scope).
- **Build** (ADR 0029 IR1 to IR5, IR7):
  - **the ticket type:** `TicketType.INSIDER_CASE` with prefix `SEC-ITP` (insider threat programme, ADR 0029 Q1), and the workflow `insider_case` (`open`, `investigating`, `referred`, `closed`);
  - **the models:**
    - `InsiderTrigger` (`kind`, `reference`, `summary`) and `InsiderOutcome`;
    - `SubjectPseudonym`, `RevealRequest`, `RevealDecision`, `CollectionRequest`;
    - `LegalHold`, `LegalHoldTask`, `LegalHoldRelease`;
    - the stub (`TicketStub`: id, type, state, team, created, review date, fixed title);
  - **roles and configuration:** `Role.HR_CASE_OFFICER`, `Role.LEGAL_COUNSEL`; `ConfigDomainId.INSIDER`; the routes of AN-022 and AN-024;
  - **policy:**
    - the read level `stub` (SOC roles outside the owning team), the case level (topic `insider`) and the identity level (an active reveal);
    - the topic `insider` in `needToKnow` (ceiling of roles in code), separate from `hr`;
    - the rules of the two new roles;
    - the approval subjects `insider_reveal`, `insider_collection`, `insider_extension` and `legal_hold_release`;
    - no route of `platform_admin` or `employee` reaches a case;
  - **the next `rbac` content version** for the demo: `needToKnow.insider.grantedToTeams: [insider-risk]`, the reveal steps (`hr_case_officer` of `hr-er`, then `legal_counsel` of `legal`), the release step (a second `legal_counsel` of `legal`; the DPO alternative of ADR 0029 IR7 is a content choice, not in the demo);
  - **a migration:**
    - the ticket type check;
    - `insider_case_subjects` (forced row level security, no grant to `app_rw`) with the `SECURITY DEFINER` functions `insider_subject_reveal` and `insider_subject_match`;
    - `legal_holds`, `legal_hold_objects` and `legal_hold_tasks`.
- **Owns:** `packages/contracts/`, `packages/contracts-ts/` (regenerated), `packages/policy/`, `config/rbac/` (the demo version), the new migration, their tests.
- **Acceptance:**
  - a SOC analyst outside `insider-risk` reads only the stub, and never the subject, the trigger or the title (tests);
  - `auditor` reads the case pseudonymised, `platform_admin` gets 404 (tests);
  - the reveal steps refuse the requester, a named reader, the same person twice and a person outside the group (tests);
  - `app_rw` cannot read `insider_case_subjects` directly, and the reveal function returns nothing without an active reveal (database tests);
  - with baseline version 1 nobody reads a case (test);
  - `SEC-ITP-…` is accepted only for `insider_case` (test);
  - `make check`.

#### AN-030 CTI contracts and kinds

- **After:** ADR 0030 accepted; merged before AN-010 (changed 2026-11-17).
- **Build** (ADR 0030 CT1, CT2, CT4 to CT6):
  - **the kinds** `vibesoar_connector_sdk.kinds.cti`:
    - the query kind `cti.objects` (collection id, `added_after`, `limit`, `next`, `match_type`);
    - the action kind `cti.publish_objects` (collection id, an envelope of at most 100 objects; risk floor `medium`; blast radius 1 collection; dry run `preview`; `targets()` the collection);
  - **the paging strategy `taxii`** in `plan.py` (`added_after` from the cursor, exclusive; `more` and an opaque `next`, sent back unchanged; only `more` ends the loop, since a server may cap `limit` silently; the cursor from `X-TAXII-Date-Added-Last`);
  - **the transport rules** of CT1: received media types compared by type and `version` (parameters such as `charset` accepted), errors as TAXII error objects or plain `application/json`, Basic or Bearer (Bearer for OpenCTI service accounts);
  - **the Silver contracts** for CTI indicators and reports (in `vibesoar_contracts.silver`, next to `indicators`): STIX id, version, pattern, `matchable` with its reason, values, TLP, confidence, validity, producer, collection;
  - **the TLP vocabulary** (1.0 and 2.0 ids from the standard and the OASIS extension, plus OpenCTI's AMBER+STRICT id `marking-definition--826578e1-40ad-459f-bc73-ede076f81f37`; CLEAR also as the TLP 1.0 WHITE id `marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9`; ADR 0030 CT4);
  - **the publish answer:** 200 or 202 with a status resource, and the read-back result (`published` or `not_confirmed`, CT6);
  - **the advisory source:** `cti` with the producer and collection on `SEC-ADV`;
  - **the sighting routes:** `previewSighting`, `requestSighting` (AN-034);
  - **the golden kinds snapshot** updated by adding the two kinds only. Every existing kind is unchanged byte for byte (`tests/kinds/test_kinds_golden.py`).
- **Owns:** `packages/contracts/`, `packages/contracts-ts/` (regenerated), `packages/connector-sdk/src/vibesoar_connector_sdk/kinds/` (the new module and the registries), `packages/connector-sdk/src/vibesoar_connector_sdk/plan.py` (the strategy), their tests and READMEs.
- **Acceptance:**
  - kind tests: refusals for a lower risk, a higher blast radius and an envelope over 100;
  - paging tests with `more` true and false, with a missing `next`, with a final empty page `more: false` after a full page `more: true`, and with a page shorter than `limit` but `more: true`;
  - media-type tests: `application/taxii+json;version=2.1;charset=utf-8` accepted, another `version` refused; a plain `application/json` error read;
  - the kinds golden file differs only by the two kinds (test);
  - `make check`.

#### AN-031 The TAXII 2.1 mock in the mock world

- **After:** ADR 0030 accepted.
- **Build** (ADR 0030 CT7):
  - **the module** `vibesoar_connectors_mock.taxii`, served by `apps/mockworld` under `/taxii`:
    - discovery `/taxii/taxii2/`, one API root, collections, objects (GET with `added_after`, `limit`, `next`, `more`, `match[type]`, `match[id]`; POST of an envelope answering 202 with a status);
    - **an OpenCTI-like tenant** that mimics the spike's quirks (ADR 0030 CT7): an empty last page with `more: false` after a full page with `more: true`; an opaque base64 `next`; a silently capped `limit`; `Content-Type` with `charset`; `application/json` errors; ids rewritten with the original in `extensions[…].stix_ids`; `modified` set to the server's time; `valid_until` and `confidence` filled; expired indicators served `revoked: true`, and one un-revoked in a later version; 200 on POST; a sighting without `where_sighted_refs` dropped while the status says complete; the TLP 2.0 marking-definition object refused with 403 for the writer;
    - manifest, versions and status;
    - the media type `application/taxii+json;version=2.1` (406 otherwise), Basic and Bearer authentication, `X-TAXII-Date-Added-First` and `-Last`;
    - failure injection as TAXII error objects;
  - **tenants** as every product has (`X-Mock-World-Tenant`), with tokens from `dev-secrets`;
  - **the demo content**, fictional:
    - indicators for `203.0.113.47`, `update-check.example`, the stealer's SHA-256 and `invoices-portal.example`;
    - a `report` about 7-Zip CVE-2025-0411 with its `vulnerability`;
    - one revoked, one expired, one TLP:RED, one `AND` pattern and one Sigma indicator; one AMBER+STRICT with OpenCTI's id;
    - the bank's `identity`;
    - a writable collection `knots-sightings`;
  - every object is valid STIX 2.1, checked with an independent validator in the tests (*to check:* the OASIS `stix2-validator`'s licence; BSD-3-Clause expected, against the allowlist).
- **Owns:** `packages/connectors-mock/src/vibesoar_connectors_mock/taxii.py`, its routes in `apps/mockworld/`, the mockworld README's product table, their tests. A new golden wire file for `taxii-cti` (the existing files stay frozen).
- **Acceptance:**
  - TAXII conformance tests per endpoint: paging across three pages, `added_after` excludes earlier objects, POST duplicates do not error, status kept 24 h with a frozen clock, a wrong media type gives 406, no token gives 401;
  - tests per quirk of the OpenCTI-like tenant, including the dropped sighting and the read-back that finds a sighting by its KNOTS id among the rewritten object's original ids;
  - the demo content validates as STIX 2.1;
  - `make check`.

### Wave A2

#### AN-011 Data-protection regimes in the `compliance` domain

- **After:** AN-010.
- **Build** (ADR 0028 PD5):
  - **three regime documents:** `regime-fadp-art24`, `regime-gdpr-art33` and `regime-gdpr-art34`, with `ticketTypes: [data_breach]`, the criteria from the assessment signals, the deadlines with their `kind`, the `source` and `notes` quoting ADR 0028's reading, and `validated: false`;
  - **the signals** from a breach assessment in `vibesoar_compliance.signals` (a `BreachFacts` input next to `TicketFacts`);
  - **the guardrails** CMP6 (a `data_breach` regime has a `discovered` deadline), CMP7 (a statutory rule within its legal ceiling, stated in the data) and CMP8 (a target at most 30 days);
  - **a late `statutory` submission** requires `delayReason` (`createReportSubmission`, `422 delay_reason_required`);
  - **for the privacy regimes,** a submission requires an approved draft (`409 draft_not_approved`), checked through AN-013's draft store (a seam here, its store there; until AN-013 merges, the check refuses every privacy submission, failing closed);
  - **the content:** the documents go into `config/compliance/` as demo version 2, with suite cases giving exact due times for fixed anchors;
  - **the demo reset** promotes version 2 with the compliance owner's approval.
- **Owns:** `packages/compliance/` (not the existing regime files and not the golden snapshot), `config/compliance/` (version 2 only), `apps/api/src/vibesoar_api/compliance/` (the submission checks), `scripts/demo_config.py` (the version 2 step), their tests and READMEs.
- **Acceptance:**
  - version 1 equivalence unchanged (`test_compliance_golden.py` passes as it is);
  - each new guardrail refuses with its code (tests);
  - GDPR Art. 33's 72 h from awareness, and a late submission without a reason refused (tests with a frozen clock);
  - the FADP target labelled `target` in the API answer (test);
  - `make check`.

#### AN-012 The `privacy` configuration domain

- **After:** AN-010.
- **Build** (ADR 0028 PD6): the domain under ADR 0017 with its full life cycle.
  - `config/privacy/breach.yaml`:
    - the controllers (`example-privatbank-ag` CH with `dpo-ch`, `eu-subsidiary` LU with `dpo-eu`);
    - the vocabularies of data categories, subject categories and harms;
    - the risk matrix and its floors;
    - the notice templates (the four sections);
    - retention 10 years.
  - the guardrails PRV1 to PRV6;
  - the suite;
  - the owner: `ciso-office` through the existing `VIBESOAR_CONFIG_OWNER_GROUP` (ADR 0028 Q6; `owner_for` unchanged, no new setting). The README says that the DPO has no veto on the method, by the user's decision;
  - the impact report (structural diff; a rating floor removed is `wider`);
  - failing closed for the breach routes only (`privacy_config_unavailable`, `/readyz` degraded);
  - the registry entry `PrivacySpec` in `vibesoar_policy.config.domains`;
  - `vs-config adopt` support;
  - the demo reset commits version 1.
- **Owns:** `packages/compliance/src/vibesoar_compliance/privacy/` (schema, compiler, guardrails, suite, impact, active value), `config/privacy/`, the domain registry entry, `apps/api/src/vibesoar_api/config/` (only the domain's registration and its 503 scope), `scripts/demo_config.py` (the domain), the runbook's configuration section for the domain, their tests and READMEs.
- **Acceptance:**
  - each guardrail refuses with its reason code (tests);
  - a change without the owner's approval (an `approver` of `ciso-office`) cannot be promoted, and an owner approval by an `approver` of `dpo-ch` is refused (tests);
  - an unloadable version stops `createBreach` with 503 and leaves `getTicket` at 200 (test);
  - 13-config lists seven domains and still passes (e2e change needed, AN-090);
  - `ConfigDomainId.PRIVACY` added and its entry removed from `PENDING_DB_VALUES` in `packages/db/tests/test_knots_schema.py` (AN-010's migration 0048 already allows `privacy` in the `config_domain` checks, so no migration);
  - `make check`.

#### AN-021 The `insider` configuration domain

- **After:** AN-020.
- **Build** (ADR 0029 IR2, IR6, IR8): the domain under ADR 0017 with its full life cycle.
  - `config/insider/guardrails.yaml`:
    - the trigger kinds;
    - the legal entities covered: `example-privatbank-ag` (`CH`) and `eu-subsidiary` (`LU`), both under the Swiss rules (ADR 0029 Q5), the `LU` entry with the warning in `notes`;
    - review period, extension and collection window;
    - retention per outcome;
    - reveal duration and number of readers;
    - `dpiaReference` and `employeeNoticeReference`.
  - the floors IRG1 to IRG8 and the ceilings of IR6, in code;
  - a version without both references is refused, and so is a legal entity without a country code;
  - the owner setting `VIBESOAR_CONFIG_INSIDER_OWNER_GROUP` (default `dpo-ch`, approving role `approver`; ADR 0029 Q4), through `owner_for`;
  - widening needs the owner's approval, narrowing the two platform admins;
  - failing closed for opening, revealing, extending and releasing (`insider_config_unavailable`), with the retention sweep waiting;
  - the registry entry;
  - the demo reset commits version 1.
- **Owns:** `packages/policy/src/vibesoar_policy/config/insider/`, `config/insider/`, the domain registry entry, `apps/api/src/vibesoar_api/config/` (only the domain's registration, its owner setting in `settings.py` and its 503 scope), `scripts/demo_config.py` (the domain), the runbook's configuration section for the domain, their tests and READMEs.
- **Acceptance:**
  - a version that enables a trigger kind `ueba_score` is refused by IRG1 whatever its schema says (test);
  - a ceiling exceeded is refused (test per ceiling);
  - a version without `dpiaReference` or `employeeNoticeReference` is refused (test);
  - an owner approval by an `approver` of `dpo-ch` is accepted and one of `insider-risk`, `legal` or `ciso-office` is refused (tests);
  - an unloadable version refuses `openInsiderCase` and keeps case reads working (test);
  - `make check`.

#### AN-024 Legal holds for every ticket

- **After:** AN-020.
- **Build** (ADR 0029 IR7):
  - **the API module** `apps/api/src/vibesoar_api/legal_holds/`:
    - `orderLegalHold` (by a `legal_counsel`, with Legal's reference and a reason, over tickets with their children and links);
    - `addLegalHoldTask` and `confirmLegalHoldTask` (external holds, by product and object);
    - `requestLegalHoldRelease` and `decideLegalHoldRelease` (four-eyes through the release step of the `rbac` content: a second `legal_counsel` in the demo, the DPO as the content alternative; ADR 0029 IR7);
    - `listLegalHolds`;
  - **at order time:** the linked signals' Bronze rows are copied to `bronze_evidence` if they are not yet, and the enrichment sections are snapshotted;
  - **every delete path checks holds first** and refuses with `legal_hold`. Find them all and list them in the README:
    - the Bronze purge (`vibesoar_layers.retention`);
    - the signal purge;
    - attachment removal;
    - the insider retention sweep (AN-022);
    - breach retention (none yet, the seam only).
  - **the hold banner** in the ticket's API answer for its readers.
- **Owns:** `apps/api/src/vibesoar_api/legal_holds/`, the hold check in `packages/layers/src/vibesoar_layers/retention.py`, in the signal purge (find it) and in `packages/attachments/` (removal only), their tests and READMEs. The `bronze_purge` function's change is in AN-020's migration or a new one, as found.
- **Acceptance:**
  - a held ticket's linked Bronze rows survive a purge whose cutoff covers them (database test);
  - a held attachment cannot be removed (test);
  - a release needs a second person and is refused for the orderer (test);
  - one audit record and one activity entry per order, task, request and decision;
  - `make check`.

#### AN-032 The `taxii-cti` connector: Bronze, Silver, Gold, the graph and a detection rule

- **After:** AN-030 and AN-031.
- **Build** (ADR 0030 CT1 to CT4):
  - **the definition** `connectors/taxii-cti/connector.yaml` (product-neutral, `taxii` paging, the TAXII media type, Basic or Bearer through a slot);
  - **the instance** `cti-mock` in `config/connectors/` (demo version 2, with the owner's approval in the demo reset): API root, discovery URL, collections with direction and `advisories`;
  - **the notebooks** under `capabilities/detection/`:
    - `bronze/bronze-taxii-cti.ipynb` and `bronze/bronze-taxii-cti-requests.ipynb`;
    - `silver/silver-cti-stix.ipynb`;
    - the Gold `indicators` contribution, with the source named;
  - **the STIX handling:** the Pydantic subset and the pattern parser (code, never `eval`; the supported comparisons of CT2, everything else `matchable: false` with its reason), versions, `revoked`, `valid_until`, TLP mapping with the RED refusal and the "only raise" floor;
  - **a platform's rewrites** (ADR 0030 CT2, seen with OpenCTI): the served id is the key and the original ids in `extensions[…].stix_ids` are aliases (`merged_by_alias`); a version that differs only by `modified` is `unchanged`; a platform-filled `valid_until` or `confidence` is kept as served;
  - **revoked follows the source** (ADR 0030 Q8, decided by the user 2026-11-16): the newest version from the CTI source wins, so an un-revoked indicator becomes active again; every change of an indicator's state (revoked, un-revoked, expired) writes one audit record and one activity entry. the activity entry goes on each open ticket whose entity references link the indicator's entity; when no ticket links it, the audit record alone records the change (no orphan activity entry);
  - **the entity graph:** upserts with the `cti.<instance>` attribute and the source;
  - **`cti.yaml`** in the `detection` domain (demo version 2): the TLP mapping, the outgoing default and the detection rule "traffic or DNS to an active CTI indicator", disabled in the current version and enabled in demo version 2. *To check:* `sigma.py` lookups or the Decide notebook; say which and why;
  - **counts** per run (`cti.ingested`).
- **Owns:** `connectors/taxii-cti/`, the new notebooks and their tests and scenarios under `capabilities/detection/`, the STIX parser module (in `packages/connector-sdk/src/vibesoar_connector_sdk/stix/` or the notebook's library, as found), `config/connectors/` and `config/detection/` (demo version 2 only), the detection rule file, their tests and READMEs. Changes to existing notebooks or the Gold contract are a contract change.
- **Acceptance:**
  - `notebooks test` for every new notebook;
  - parser tests for every supported pattern and for each refusal reason;
  - RED refused and counted (test);
  - a revoked indicator stops matching at once, and an un-revoked one matches again, each change with one audit record and one activity entry (tests);
  - against the mock's OpenCTI-like tenant: rewritten ids keep one indicator, a `modified`-only version adds no history row, an expired indicator served `revoked: true` stops matching (tests);
  - RED refused even when the server has not filtered it (test);
  - the broker's sealing and declared-requests rules hold for the new source (tests);
  - version 1 of `detection` and `connectors` unchanged (equivalence on the demo world);
  - the new golden wire file;
  - `make check`.

### Wave A3

#### AN-013 The breach API: assessment, sign-off, drafts, notices, register

- **After:** AN-011 and AN-012.
- **Build** (ADR 0028 PD1 to PD4, PD8): the module `apps/api/src/vibesoar_api/breaches/`.
  - **Create a breach** (`createBreach`): from an incident by a person who works it, or stand-alone by a member of a DPO team named in `privacy`. It is a `data_breach` child with the controller, `discoveredAt` with its rationale and its rules, routed to the controller's DPO team.
  - **The assessment:** `getBreachAssessment` and `updateBreachAssessment` (revisions, the suggested rating from the active `privacy` version, a lower rating only with a rationale, suggestions from the graph's signals).
  - **The sign-off:** `requestBreachSignOff` and `decideBreachSignOff` (subject `breach_assessment`, step `dpo`, an `approver` through the `group` step of the controller's DPO team, never the assessor, bound to the revision hash; the risk evaluation is part of what is signed). A mismatch between the `rbac` breach steps and the `privacy` controllers refuses every decision with `breach_steps_mismatch`.
  - **Authority drafts:** `createBreachDraft` (stored, CID removed and refused if a CID pattern remains) and `decideBreachDraft` (four-eyes).
  - **Data-subject notices:** `createBreachNotice` (from a template, the four sections checked), `decideBreachNotice` and `recordBreachNoticeSent` (channel, count, time, reference; never recipients).
  - **The register:** `listBreachRegister` and `exportBreachRegister` (JSON lines and CSV, one audit record with its hash).
  - **Closing:** the closure checks (`documentation_incomplete` with the missing parts).
  - **Audit:** every read of an assessment or the register is a sensitive-read audit record.
  - **Storage:** a migration for `breach_assessment_revisions`, `breach_drafts` and `breach_notices`, with forced row level security by ticket.
- **Owns:** `apps/api/src/vibesoar_api/breaches/`, the new migration, their tests and README.
- **Acceptance:**
  - a sign-off by the assessor, by a member of the other controller's team, by an `approver` outside the DPO teams, or after a later edit is refused (tests);
  - `breach_steps_mismatch` when the `rbac` steps name another group than the controller's DPO team (test);
  - a submission for `gdpr-art33` without an approved draft gives 409 (test);
  - a notice without a required section cannot be approved (test);
  - a breach cannot close with missing documentation (test per part);
  - `platform_admin` gets 404, `auditor` reads and gets 403 on writes (tests);
  - one audit record and one activity entry per mutating call, and event payloads without free text (tests);
  - `make check`.

#### AN-022 The insider case API: trigger, pseudonyms, reveal, collection, review, retention

- **After:** AN-021 and AN-024.
- **Build** (ADR 0029 IR2 to IR6, IR10): the module `apps/api/src/vibesoar_api/insider_cases/`.
  - **Opening:** `openInsiderCase` with the trigger and the floors IRG1 to IRG8, each refusing with its code. A link to a ticket trigger, never a parent.
  - **Pseudonyms:** the pseudonym per case, and the subject link through the `SECURITY DEFINER` function.
  - **The pseudonymising serializer** for the case, its activity, entity references, linked evidence (signals, linked Bronze rows, enrichment sections) and attachment metadata, using the directory's aliases.
  - **Earlier cases:** the count by a keyed hash, the key from the secrets provider.
  - **Reveals:** `requestSubjectReveal`, `decideSubjectReveal` and the reveal's expiry; `getCaseSubject` (identity, for reveal holders only, one `insider.subject_read` per read).
  - **Collection:** `requestCollection` and `decideCollection` (Legal, window ceiling).
  - **Review and closing:** `extendInsiderCase` (Legal), the review date and `review_overdue`, and `closeInsiderCase` with the outcome.
  - **Retention:** the worker task `vibesoar.insider.retention` (daily; deletes per IR6; skips held cases; waits on an unknown configuration).
  - **Notifications:** without title or subject.
- **Owns:** `apps/api/src/vibesoar_api/insider_cases/`, the worker task in `apps/worker/src/vibesoar_worker/insider/`, their tests and READMEs.
- **Acceptance:**
  - one test per floor (IRG1 a UEBA reference refused, IRG2 an automation actor refused, IRG4 a subject not in the trigger refused, IRG8 a subject of a legal entity not covered refused, and an `LU` subject accepted under the Swiss rules);
  - no serialized case contains the subject's login, UPN, mail address or display name for a reader without a reveal (a property test over the demo case and the directory's aliases);
  - a reveal expires on time (frozen clock);
  - deletion after `no_finding` removes the link and the evidence copies and keeps the stub, trigger kind and approvals, and a held case is not deleted (tests);
  - one audit record and one activity entry per mutating call;
  - `make check`.

#### AN-033 Advisories from CTI

- **After:** AN-032.
- **Build** (ADR 0030 CT5):
  - a worker step that turns a `report` of an `advisories: true` collection into `SEC-ADV`: source `cti`, producer and collection, plain-text description, criteria from referenced vulnerabilities and `software`;
  - once per STIX id; a later `modified` adds a system note with the changed fields;
  - a closed advisory is never reopened; `revoked` gives a note only;
  - team: the first detection team;
  - the advisory page's API shows the CTI source.
- **Owns:** the worker module (`apps/worker/src/vibesoar_worker/cti_advisories/`, changed 2026-11-17 from `cti/` so that AN-033 and AN-034 run in parallel, next to AN-032's `cti_indicators/`), `apps/api/src/vibesoar_api/advisories/` (the source on the read only), their tests and READMEs.
- **Acceptance:**
  - the 7-Zip report of the mock becomes one advisory whose applicability check finds `LAPTOP-ZH-0412` (test against the demo inventory);
  - a second run creates nothing (test);
  - a new version adds one note (test);
  - one `ticket.created` per advisory;
  - `make check`.

#### AN-034 Sightings back to the CTI platform

- **After:** AN-032.
- **Build** (ADR 0030 CT6):
  - **Preview:** `previewSighting` on an incident, for indicators received from an instance with a `publish` collection; it answers the exact STIX JSON.
  - **Request:** `requestSighting` creates an action run of `cti.publish_objects` (risk `medium`, the existing step, dry run `preview`, confirmation).
  - **The sighting's content:** a UUIDv5 id; `created_by_ref` and `where_sighted_refs` both the bank's identity, sent along in the envelope (ADR 0030 Q4 B, changed by the user 2026-11-16 after the OpenCTI spike: OpenCTI drops sightings without `where_sighted_refs`); no instance setting for it; outgoing TLP as marking refs only, TLP 2.0 plus the TLP 1.0 equivalent, which is the one that survives at OpenCTI; never the marking-definition object; no observed data.
  - **The leak check:** it refuses any value of an internal entity of the incident (`sighting_leaks_internal_value`).
  - **The answer:** 200 or 202 with a status are both accepted. The worker follows the status until success or failure, then confirms by reading the sighting back by its KNOTS id (in `x_opencti_stix_ids` where the server rewrote the id) with its TLP marking, never by the TAXII status alone. The system note says `published` or `not_confirmed`.
  - **The writer identity:** each publish collection has a dedicated low-privilege writer identity (for example `knots-sightings-writer`), separate from the reading account; the instance holds its secret reference only. Observed in the spike: a TAXII user who was not an authorized member of a push collection could still post to it, and the data was written as the collection's identity; reported to the user.
- **Owns:** `apps/api/src/vibesoar_api/cti/` (new), the worker's publish step in `apps/worker/src/vibesoar_worker/cti_publish/` (changed 2026-11-17 from `cti/`, see AN-033), their tests and READMEs.
- **Acceptance:**
  - a sighting reaches the mock's `knots-sightings` collection once, even when retried (test);
  - every sighting carries `where_sighted_refs` = the bank's identity and no marking-definition object (test);
  - on the OpenCTI-like tenant: a 200 is accepted; a sighting the server drops while its status says complete ends `not_confirmed`, never `published` (test);
  - a payload with an internal host name, IP, login or mail address is refused (test per kind);
  - the requester cannot approve (test);
  - a CTI outage degrades only the sighting, and the incident page still loads (test);
  - one audit record and one activity entry per request, decision and result;
  - `make check`.

#### AN-035 OpenCTI Community Edition as an optional profile

- **After:** Legal's yes on ADR 0030 Q2 (the user decided 2026-11-16 to ask Legal first; stop point 2); AN-032. AN-030 to AN-034 and AN-036 do not wait for it.
- **The spike of 2026-11-16** (ADR 0030 CT8). The user directed a local development-and-testing trial on a developer PC (the EE licence's section 2 permits copying solely for development and testing); nothing was merged. Its results are internal: the EE licence forbids disclosing EE test results to third parties. OpenCTI 7.261116.0 ran with OpenSearch 3.8.0, Valkey 9.1.3, RabbitMQ 4.3.7 and versitygw v1.11.0, pinned by the digests in CT8, in about 3.4 GiB. The egress tests on the internal network passed, and the EE fields read inactive. versitygw was chosen; SeaweedFS is not needed. Unproven: long runs, OpenCTI's UI in a browser (its CSP allows images from any `https://` source), the `xtm_one_url` default (`https://common.xtm1.filigran.io`, inert without a token).
- **Step 1, report and stop:**
  - for each image of ADR 0030 CT8 that the profile needs: the spike's version and digest, or a newer one with the reason, the main program and its licence, the vendor's SBOM or attestation, and the size;
  - the hardware: the spike's measurement and OpenCTI's docs (platform 2 cores and 8 GB, search 2 cores and 8 GB or more);
  - a note for the bank: OpenCTI's LTS builds block the API until a licence is validated, so a bank that wants LTS needs a Filigran agreement.

  The orchestrator shows it to the user.
- **Step 2, after the user's OK:**
  - **the profile** `KNOTS_OPENCTI=full` in `infra/docker-compose.yml`: platform, worker, OpenSearch, Valkey, RabbitMQ and the S3 substitute; no connectors, no XTM One, no Composer;
  - **every image** pinned by version and digest and listed in `[images]` with its reason (ADR 0026 I4);
  - **the network:** an `internal: true` compose network for every OpenCTI service; only the KNOTS worker joins it, and the UI is bound to `127.0.0.1`;
  - **EE and telemetry off:** `TELEMETRY_MANAGER__ENABLED=false`, `HUB_REGISTRATION_MANAGER__ENABLED=false`, `XTM__XTMHUB_URL=""`; never `APP__ENTERPRISE_EDITION_LICENSE`, `XTM__XTM_ONE_URL` or `XTM__XTM_ONE_TOKEN`, and `scripts/check_licenses.py` fails if a compose file names them;
  - **a bootstrap** (idempotent, names and counts only): the admin password and a KNOTS reading service account token (TAXIIAPI, APIACCESS, APIACCESS_USETOKEN; Bearer) in the secrets provider, the TAXII collections in OpenCTI (an indicators collection to read, `knots-sightings` to publish), a dedicated low-privilege writer identity for `knots-sightings` (`knots-sightings-writer`, its token in the secrets provider; ADR 0030 CT6), and the `taxii-cti` instance `cti-opencti` as a connectors version proposed, never promoted by the bootstrap;
  - **the readiness check** `opencti_enterprise_active`: it reads `settings.platform_enterprise_edition.license_validated` and flags `license_enterprise` (field names from the spike);
  - **the runbook section:** start, stop, no SSO in CE, the EE controls, the air gap, upgrades under ADR 0026, LTS needs a Filigran agreement, the platform's rewrites of ids, `modified`, `valid_until` and `confidence` (ADR 0030 CT2), and the writer identity per push collection.
- **Owns:** `infra/docker-compose.yml` (the profile only), `infra/opencti/` (new), `licenses-allowlist.toml` (`[images]` entries), `scripts/check_licenses.py` (the EE variable check), the worker's readiness check (find the module), `docs/runbook.md` (the OpenCTI section), their tests.
- **Acceptance:**
  - on slot 1:
    - OpenCTI starts with Valkey and versitygw, and stays healthy over a long run (the spike's gap; the issue says how long and why);
    - the worker reads the indicators collection and publishes one sighting through `cti-opencti`, confirmed by read-back;
    - a reading account that posts to `knots-sightings` gains no more than the writer identity's rights (test of the spike's authorization finding);
    - no container of the profile resolves or reaches an outside address (a test from inside the network);
    - `opencti_enterprise_active` is false on the live profile;
  - `opencti_enterprise_active` turns true against a stubbed settings answer with `license_validated: true`, and flags `license_enterprise: true` (unit test; a fake-licence test would need the forbidden variable, so none is written);
  - `check_licenses.py` passes, and fails with the EE variable in a compose file (test);
  - the default stack without the profile is unchanged (`make demo-reset` on the slot, demo-play 0 failed);
  - if Valkey or versitygw fails in the long run: the report says what failed, and the profile is not merged (stop point 2).

### Wave A4

#### AN-014 The breach pages in the web

- **After:** AN-013.
- **Build** (ADR 0028):
  - **on the incident:** "Possible personal-data breach" (create with controller and awareness), and the linked breaches with state and next deadline;
  - **the breach page:**
    - the assessment form (vocabularies from the active `privacy` version, counts as number or range with "estimate", the suggested rating and its inputs, the rationale);
    - the sign-off with its state;
    - the clocks per regime, with "legal deadline" and "bank target" labelled differently;
    - the drafts and notices with their approvals;
    - the submission dialog asking for the delay reason when late;
  - **the register page** (filters by controller, rating, reported or not, year; the export);
  - i18n for every string; the API answers validated with the generated zod schemas.
- **Owns:** `apps/web/src/breaches/` (new), the incident page's entry point (find it; only the entry), their tests.
- **Acceptance:**
  - Vitest for each state (new, assessing with suggestion, signed off, notifying with a late statutory deadline, closed), the masking of a `cid` breach for a reader without need-to-know, and the target and statutory labels;
  - an e2e flow written as `e2e/tests/22-breach.spec.ts` (proven in AN-090);
  - `make check`.

#### AN-023 No path from a person to a case, and UEBA's case route

- **After:** AN-022.
- **Build** (ADR 0029 IR4, IR9):
  - **leave insider cases out of every path from a person**, for every reader, each with a test:
    - the risk page's linked work items (`ueba_risk`);
    - entity neighbourhoods and the graph;
    - entity and ticket search;
    - the `involved` filter and queue;
    - the trigger incident's links and activity (only "linked to an insider risk case", for the case's readers);
    - the markdown reference renderer (a stub's fixed title);
    - notifications and digests;
    - exports (the audit export carries pseudonyms only);
  - **`openUserRiskCase`** (Q6 as decided): routed to the first detection team, with the text "possible account compromise"; it can never create an `insider_case`;
  - the risk page shows no "open insider case" action.
- **Owns:** `apps/api/src/vibesoar_api/ueba_risk/`, the risk page's case button in `apps/web/src/` (find it; its label and catalog strings only), the path filters in `apps/api/src/vibesoar_api/entities/`, `tickets/` (lists, search, involvement), `activity/` (references), the markdown reference resolver (find it), the notification composer (find it), their tests. `e2e/tests/20-ueba-risk.spec.ts`, updated to the new routing, not loosened.
- **Acceptance:**
  - one test per path: a reader with every other right, including the topic `insider`, finds no link from `user:u10227` to `SEC-ITP-…`;
  - `openUserRiskCase` creates an incident for `soc-l2`, never an `insider_case` (test);
  - **spec 20 changed, not loosened** (ADR 0029 Q6): its step 3 and header say that the risk page opens a "possible account compromise" incident; the test expects `type: incident`, `assignmentGroupId: soc-l2` (not `insider-risk`), a title that says possible account compromise, the public factors only, and still no HR value (`HR_VALUES`); the page offers no "open insider case" action; steps 1 and 2 are unchanged;
  - `make check`.

#### AN-025 The insider case pages in the web

- **After:** AN-022 and AN-024.
- **Build** (ADR 0029):
  - **the stub row** in lists for SOC readers ("Insider risk case", team, state, dates);
  - **the case page**, pseudonymised: the trigger, the evidence with pseudonyms, the earlier-case count, the review date and "review overdue";
  - **the reveal:** the request (reason, readers, duration) and the approval screens for `hr_case_officer` and `legal_counsel`; after a reveal, the banner "Revealed to you until … by … and …";
  - **collection requests and extensions;**
  - **the legal hold panel** on any held ticket (order, tasks, release with four-eyes);
  - **"Open insider case" on an incident:** for the owning team, the trigger kind and reference prefilled, the refusals shown with their reason;
  - i18n; zod validation of answers.
- **Owns:** `apps/web/src/insider/` (new), `apps/web/src/legal-holds/` (new), the incident page's entry point and the list row for stubs (find them; only those), their tests.
- **Acceptance:**
  - Vitest for the stub row, the pseudonymised page (no alias of the subject in the DOM, tested), the reveal states (requested, HR approved, revealed, expired), the hold panel and each refusal;
  - an e2e flow written as `e2e/tests/23-insider.spec.ts` (proven in AN-090);
  - `make check`.

#### AN-036 The CTI pages in the web

- **After:** AN-033 and AN-034.
- **Build** (ADR 0030):
  - **the connector page of `taxii-cti`:** collections with direction, the last run's counts (read, accepted, refused per reason);
  - **on an entity:** the CTI attribute (producer, confidence, TLP, validity, active or not);
  - **on an incident:** "Report sighting", with the preview of the exact JSON, the approval state and the result;
  - **on an advisory:** the CTI source;
  - i18n; zod validation.
- **Owns:** `apps/web/src/cti/` (new), the entity, incident and advisory pages' entry points (find them; only those), their tests.
- **Acceptance:**
  - Vitest for each state, including a refused sighting with its reason, a sighting `not_confirmed` after read-back, an expired indicator and an un-revoked one;
  - an e2e flow written as `e2e/tests/24-cti.spec.ts` against the mock (proven in AN-090);
  - `make check`.

#### AN-037 Connector egress to an internal product: a CA file and the homelab settings

- **Added 2026-11-17** (the user chose to connect `taxii-cti` to an OpenCTI instance, option 2). A bank's internal products (its OpenCTI, its SIEM) carry certificates of the bank's own CA. Today the connector transport trusts only certifi's bundle (`vibesoar_connector_sdk.http`, `create_ssl_context(trust_env=False)`), and the homelab overlay hardcodes `VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST: mock-world`. AN-035 meets the same wall.
- **After:** nothing (it runs beside AN-034; keep away from `plan.py`, the response models and the TAXII pager).
- **Build:**
  - **`VIBESOAR_CONNECTOR_CA_FILE`:** an optional PEM bundle that connector transports trust **in addition to** certifi's bundle; never `trust_env`, never `SSL_CERT_FILE`. Read and parsed at process start; an unreadable file, no certificate in it, a private key in it, or a certificate that is not a CA refuses the start with a reason code (fail closed; never a silent fallback to certifi only). Hostname checks and TLS 1.2 or later stay as they are. The secrets provider's own `VIBESOAR_SECRETS_CA_FILE` is unchanged. `/readyz` or the start log names the file's fingerprint (SHA-256 of each CA), never a path outside the documented mount.
  - **The homelab overlay:** `VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST` for api and worker from `KNOTS_CONNECTOR_EGRESS_ALLOWLIST` (default `mock-world`, so nothing changes without it), and an optional connector CA mounted read-only from `infra/homelab/` (default: none), both carried by `scripts/homelab/init.py` into `.env.homelab` and documented in `docs/homelab.md` with how to add an internal product (DNS name with an A record, the allowlist entry, the CA, the secret reference). Set `VIBESOAR_CONNECTOR_EGRESS_DENIED` as the runbook asks for production, if the homelab lacks it.
  - **The runbook:** the internal-CA setting for a bank (where the bundle lives, rotation, that it widens trust only for connector egress).
- **Owns:** `packages/connector-sdk/src/vibesoar_connector_sdk/http.py` and a new module beside it for the CA bundle, the worker's and API's settings for the new variable (find them; only that variable), `infra/homelab/`, `scripts/homelab/`, `docs/homelab.md`, `docs/runbook.md` (the internal-CA section), their tests.
- **Acceptance:**
  - a transport with the CA file reaches a TLS test server whose certificate that CA signed, and one without it refuses the same server (test with a generated CA, no network);
  - a server signed by a public-looking CA not in the file and not in certifi is refused; a wrong hostname is refused with the CA file set (tests);
  - each refused CA file refuses the start with its reason code (test per case);
  - `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` in the environment change nothing (test);
  - the homelab overlay renders `mock-world` without the new settings, and the given allowlist and CA mount with them (test on the rendered compose config);
  - `make check`.

#### AN-038 `taxii-cti` for any TAXII 2.1 API root, and Silver's instance from the configuration

- **Added 2026-11-17** (with AN-037). The read requests of `taxii-cti` (the Bronze notebooks `bronze-taxii-cti` and `-requests`, `capabilities/detection/capability.yaml` `basePaths`, `connectors/taxii-cti/connector.yaml`) carry the mock world's API root `/taxii/api1` and collection id literally, templates may name only `tenant`, `region` and `organization` of an instance, and the Silver notebook's parameters hardcode `instance_id="cti-mock"`, the mock's collection and `advisories=True`. A version for OpenCTI's root `/taxii2/root/` fails TEST, since the mock world serves its OpenCTI-like tenant at `/taxii/opencti/taxii2/root/` (K13).
- **After:** AN-034 (it changes the same definition, notebooks, mock and SDK).
- **Build:** the smallest change, as content versions under ADR 0018 and 0021, that lets a bank read its own TAXII server's collection with its API root and collection id, proven in TEST against the mock world, and that names the instance in Silver, the graph and the advisories from the `connectors` instance (`instanceId`, `readCollections`, `advisoryCollections`) instead of the notebook. **Report the design before building** (it may touch the connector SDK's templates, a frozen path): the options (a new definition and notebook version per server with literal paths and a mock tenant at the same relative path; instance attributes allowed in request paths under a guardrail; another), each with what the owner approves and what TEST proves.
- **Owns:** decided with the design report.
- **Acceptance:** a read version for an OpenCTI-like root passes TEST against the mock world and reads the mock's OpenCTI-like tenant; Silver rows, the graph's `cti.<instance>` and the advisories carry the configured instance id (tests); version 1 and demo version 2 behave as before (tests); `make check`.

#### AN-039 The homelab's CTI source: the demo reset reads an external TAXII server when configured

- **Added 2026-11-18** (option 2, after AN-037 and AN-038). Wiring the test host to an external CTI platform by hand would not survive the next upgrade: every knots-test deploy runs `make homelab-reset`, which rebuilds the database and promotes demo version 2 of `connectors` with the mock's `taxii-cti` instance `cti-mock` (`config/connectors/demo-v2/instances.yaml`, `scripts/demo_config.py` step 5). The root-relative notebook version of AN-038 (`content-versions/detection-taxii-cti-any-root/`) is not committed by any reset step.
- **After:** AN-037 and AN-038 (merged).
- **Build:**
  - **Homelab settings** (`scripts/homelab/init.py` into `.env.homelab`, `docs/homelab.md`), all empty by default: the TAXII API root URL of an external server (`https://<name>:<port>/<api root>/`, its host on `KNOTS_CONNECTOR_EGRESS_ALLOWLIST`, refused at init otherwise), its read collection id (one plain segment), the instance id (a slug, never `cti-mock`), and a token **file name** in `infra/homelab/secrets/` (0600, git-ignored; `init` refuses a world-readable one). Init refuses a partial set.
  - **The reset**, when they are set:
    - places the token into the stack's secrets provider under its own reference `taxii-cti/<instance id>/api-token` (never the mock's `taxii-cti/api-token`), atomically, readable by the containers' user only, never printed or logged;
    - commits the root-relative notebook version over `capabilities/detection/` and runs its life cycle as the demo's other notebook versions do (TEST against the mock world's OpenCTI-like tenant, owner approval, promotion by a second admin);
    - commits demo version 2 of `connectors` with the external `taxii-cti` instance in place of `cti-mock` (endpoint URL, `instanceId`, `readCollections`, `advisoryCollections`, `defaultClassification: confidential`) and **without** `taxii-cti-publish` (sightings to an external server are AN-038's follow-up), and promotes it through the same steps as today, right after the notebooks.
  - **Unset:** the reset is unchanged byte for byte (the committed files, the versions, the promotions).
  - The local demo (`make demo-reset`) and the e2e flows never use the settings.
- **Owns:** `scripts/homelab/`, `infra/homelab/` (not `connector-ca/` contents), `scripts/demo_config.py` and `scripts/demo_capabilities.py` (only the new branch), `docs/homelab.md`, their tests.
- **Acceptance:**
  - with the settings unset, the reset's commits, versions and promotions are identical to before (test);
  - with them set, the committed `connectors` version compiles with no CON refusal and names the external instance and the new secret reference, `taxii-cti-publish` is absent, and the root-relative notebook version passes TEST against the mock world (tests, in process);
  - init refuses a partial set, a host not on the allowlist, a world-readable token file, a collection id that is not one plain segment and the instance id `cti-mock` (a test per case);
  - the token never appears in the reset's output, its logs or the committed content (test);
  - `make check`.

### Wave A5

#### AN-015 Breach demo: people, stories and the spec

- **After:** AN-014.
- **Build** (ADR 0028 PD9):
  - **demo people:**
    - the DPO of the bank (`nmarti`, "N. Marti", role `approver`, group `dpo-ch`);
    - the subsidiary's DPO (`lschmit`, "L. Schmit", role `approver`, group `dpo-eu`);
    - a deputy for each, for four-eyes (`abrunold`, "A. Brunold" for `dpo-ch`; `pwagner`, "P. Wagner" for `dpo-eu`), also `approver`;
    - none of them in any other team, so the demo shows the guard on its own; spec 22 checks that N. Marti sees no "Approve" on an action run or an access session;
    - in the realm, `org.py` and the realm membership test. *To check:* logins and names unique and fictional;
  - **three stories:**
    - the breach from `SEC-INC-48213` (Jana Meier's mailbox, about 350 persons, risk high, FADP report recorded, notice recorded as 350 letters);
    - the breach from `SEC-INC-48226` (the processor's report as awareness, about 140 clients of the subsidiary, GDPR Art. 33 within 72 h, Art. 34 by letter);
    - the stand-alone misdirected statement (risk unlikely to risk, documented, not reported);
    - each with its assessment revisions, sign-off, drafts, approvals and submissions as seed or story steps. Free ticket numbers chosen at implementation;
  - **the demo reset:** the `privacy` version 1 and the `compliance` and `rbac` demo versions in place;
  - **`22-breach.spec.ts`** completed against the stories.
- **Owns:** `infra/keycloak/` (the realm users and groups), `packages/db/src/vibesoar_db/seed/demo/org.py` (the people and groups), a new seed module `breaches.py`, new story files, the seed composition entry (find it), `scripts/demo_reset.*` and `scripts/demo_config.py` (only the steps for these versions), `e2e/tests/22-breach.spec.ts`. A change to `sec-inc-48213.yaml` or `sec-inc-48226.yaml` only if LV-011's coherence checks pass (stop point 5).
- **Acceptance:**
  - the coherence checks of `vibesoar_demo_stories` pass;
  - the realm membership test passes;
  - spec 22 passes alone after a fresh reset on slot 2;
  - the pending entries `Topic.DATA_PROTECTION` and the `breach` workflow are removed from `PENDING_DEMO_TOPICS` and `PENDING_DEMO_WORKFLOWS` in `packages/db/tests/seed_demo/` (added by AN-010; the seed tests fail until they are);
  - `make check`.

#### AN-026 Insider demo: people, stories and the spec

- **After:** AN-025.
- **Build** (ADR 0029 IR9):
  - **demo people:**
    - HR case officer `hbaer` ("H. Baer", `hr_case_officer`, group `hr-er`);
    - Legal counsel `ylang` ("Y. Lang", `legal_counsel`, group `legal`);
    - a second counsel for releases, `mkessler` ("M. Kessler"). *To check:* logins and names unique and fictional;
  - **the case `SEC-ITP-<n>` from `SEC-INC-48198`** (trigger `dlp_incident`):
    - a reveal requested by P. Frei, approved by H. Baer and Y. Lang, for P. Frei only, 14 days;
    - the legal hold `LH-…` with Legal's reference `LH-2026-019` and the tasks "mailbox", "OneDrive", "device image" confirmed;
    - outcome `referred_hr`;
  - **`SEC-INC-48198` loses the employee's name** in its description. The comment about the hold becomes a reference to the hold record;
  - **a second case from an HR referral,** closed `no_finding` 31 days ago, so the retention sweep's deletion shows in the demo;
  - **a refused attempt:** opening a case from the UEBA risk page is not offered, and an API attempt with a UEBA reference is refused with `trigger_ueba_not_allowed` (spec step);
  - **`23-insider.spec.ts`** completed.
- **Owns:** `infra/keycloak/` (realm users and groups), `packages/db/src/vibesoar_db/seed/demo/org.py`, a new seed module `insider.py`, new story files, `packages/demo-stories/src/vibesoar_demo_stories/stories/sec-inc-48198.yaml` (stop point 5), the seed composition entry, `e2e/tests/23-insider.spec.ts`. If AN-015 merged first, rebase on its realm and `org.py` changes.
- **Acceptance:**
  - the coherence checks pass;
  - spec 23 passes alone after a fresh reset on slot 2, including the pseudonymised view of a SOC L2 reader (no alias of the subject on the page) and the stub row;
  - `make check`.

### Wave A5b (added 2026-11-19)

The user asked to keep improving KNOTS after AN-026. These issues close what the run's agents found and logged; none depends on another, and none needs a decision the user still has open (K7, `cid` clearance, a `cid`-cleared Insider Risk investigator, a case's classification against its trigger's, Markdown case ids). AN-090 comes after them.

#### AN-040 Breach rights by the floor in the API, and the sweep

- **Added 2026-11-19.** AN-015's floor (`PolicySet.work_scope`: an `approver`'s `workByTicketType` only in a `groupBoundApprovers` group) is in the engine and the impact report, but three role-only checks in AN-013's module still read `work_type_rules` directly: `breaches.service._has_breach_rights`, `breaches/register.py` (the register's reader check) and `breaches/vocabularies.py`. An approver outside the DPO teams (sbrunner) therefore gets 403 instead of 404 on `createBreach`, and an empty register instead of 404. The policy sweep's `granted` (`packages/policy/src/vibesoar_policy/config/sweep.py`) ignores the floor too.
- **Build:**
  - each check asks the floor (`work_scope` with the principal's teams) or the engine, never `work_type_rules`; deny by default: a person who works no breach and reads no register finds nothing (404, the closed door of the module), the same answer as for a ticket id that does not exist;
  - the sweep's `granted` applies the floor, so the sweep's invariants hold for the floor as the engine applies it;
  - **step-up:** ADR 0028 Q5: every decision of an `approver` needs step-up MFA (`activation.yaml`, `stepUp`). Check that each breach decision (sign-off, draft, notice, regime decisions) is refused without it, as `ticket.decide` is; where it is not, add it. Report first if this needs more than the existing step-up dependency.
- **Owns:** `apps/api/src/vibesoar_api/breaches/`, `packages/policy/src/vibesoar_policy/config/sweep.py`, their tests.
- **Acceptance:**
  - an approver outside the DPO teams gets 404 on every breach route and on the register (a test per route; the route sweep's identical-answer check where it applies);
  - a DPO's rights are unchanged (the existing breach tests pass unchanged);
  - the sweep fails with the floor removed from `granted` (mutation check, reported) and passes with it;
  - each breach decision without step-up is refused (test per decision);
  - `make check`.

#### AN-041 The analyst run's pages in the menu, and the breach notice's "Sent at"

- **Added 2026-11-19.** The breach register (AN-014), the legal holds page (AN-025), the insider case pages and the CTI instances page (AN-036) have no menu or sidebar entry: HR and Legal reach a case by URL only. AN-014's notice form defaults "Sent at" to the current minute, which can lie before an approval made in the same minute (422 `sent_before_approval`, found by spec 22 on slot 2).
- **Build:**
  - menu and sidebar entries (`apps/web/src/home/menu.ts`, `apps/web/src/shell/groupSidebar.ts`) for the breach register (`auditor`, the DPO teams), the legal holds (`legal_counsel`, `auditor`), the insider case work (`hr_case_officer`, `legal_counsel`, the owning team), the CTI instances (as the page's own readers), each shown only to a reader the page serves (deny by default; the API decides, the menu follows the session's roles and teams as the existing entries do); strings through the i18n catalog;
  - the notice form's "Sent at" defaults to a time not before the notice's approval, and the form refuses a time before it with the API's code, before any call;
  - spec 07's menu checks over every `DEMO_USERS` person, the four DPOs and HR and Legal included (written, proven in AN-090).
- **Owns:** `apps/web/src/home/menu.ts`, `apps/web/src/shell/groupSidebar.ts`, `apps/web/src/breaches/Records.tsx` and the breach messages, their tests, `e2e/tests/07-*.spec.ts`.
- **Acceptance:**
  - Vitest per entry and role: shown to its readers, absent for every other demo person (a table over `DEMO_USERS`);
  - Vitest: "Sent at" never defaults before the approval, and an earlier time is refused before any call;
  - `make check`.

#### AN-042 Proof prerequisites: `ensureC14InProd` after version 3, and the homelab image test

- **Added 2026-11-19.**
  - `e2e/src/config.ts`'s `ensureC14InProd` asserts that PROD runs version 2 (C14). Once the analyst version 3 (AN-015, AN-026) is in PROD, every spec that calls it after spec 22 or 23 fails, so AN-090's full suite cannot pass.
  - `scripts/homelab/tests/test_homelab.py::test_every_backend_service_uses_the_homelab_image` fails on main with `KeyError: 'openbao-bootstrap'` (since 2026-11-17).
- **Build:**
  - `ensureC14InProd` accepts any PROD version that holds C14's rules (checked by content, not by number), and still promotes C14 when PROD runs version 1; its callers are unchanged;
  - the homelab test: find whether the test or the overlay is wrong (the `openbao-bootstrap` service has no homelab image entry); fix the one that is wrong, without loosening the test's rule that every backend service uses the homelab image;
  - `make homelab-test` in the merge queue's check if it is not there yet (report first if that is a Makefile change).
- **Owns:** `e2e/src/config.ts`, `e2e/tests/13-config.spec.ts` (its C14 path after a later version, added 2026-11-19), `scripts/homelab/tests/`, `infra/homelab/docker-compose.homelab*.yml` (the `openbao-bootstrap` entry only), their tests.
- **Acceptance:**
  - a unit test of the C14 check over versions 1, 2, a later one that holds C14 and a later one that does not;
  - `make homelab-test` passes with no failure;
  - `make check`.

#### AN-043 Gold equivalence runs that fail and then pass

- **Added 2026-11-19.** Every demo reset logs failed Gold equivalence runs before passing ones (`scripts/demo_capabilities.py` asks again every minute). Some failures fit "the reads may still be filling", but on knots-test (2026-11-18) ticketing's PROD version passed (198 compared, 0 differing), then failed (194 of 198 differing), then passed again within minutes, with the same version and the same data. That points to nondeterminism or a race in the equivalence run, not to filling reads.
- **Build:** find the cause (the equivalence run, the Gold notebook's inputs or the comparison) and fix it at the cause. If a retry is right for filling reads, it stays, but a run of the same version over the same inputs must give the same answer.
- **Owns:** decided with the design report (report first, under 300 words: the cause, the evidence, the files).
- **Acceptance:**
  - a test that reproduces the flip before the fix and passes after it;
  - a demo reset on a scratch stack, or a test in process, shows no failed equivalence run of a version that passed before;
  - `make check`.

#### AN-044 Legal's approval before a whistleblowing case leaves `open`

- **Added 2026-11-19.** ADR 0029's trigger table: a `whistleblowing_report` case is opened by a member of the owning team "with Legal's approval before the case leaves `open`". AN-022 refuses the start with 409 `legal_approval_missing`, but no route records that approval, so such a case can never leave `open` (SEC-ITP-48201 in the demo).
- **Build:**
  - a Legal approval step on a whistleblowing case: requested by the owning team, decided by a `legal_counsel` who is not the requester (four-eyes, NFR-05), with a note; one audit record and one activity entry per action; the case page shows the request, the decision and the refusal codes;
  - the start then passes for an approved case, and `legal_approval_missing` stays for every other one;
  - deny by default for everyone else, through the same closed door as the case's other routes;
  - the demo's SEC-ITP-48201 may stay `open` (its story), or gain the request; say which.
- **Owns:** `apps/api/src/vibesoar_api/insider_cases/`, `apps/web/src/insider/`, `config/insider/` (only if the step is configuration), their tests. Contract diffs: the route, the models, `openapi.json` and contracts-ts, the policy action if one is needed.
- **Acceptance:**
  - the start of a whistleblowing case passes only after Legal's approval (tests: none, requested, rejected, approved);
  - the requester cannot decide; a non-Legal reader cannot decide; the route sweep's closed door holds for the new routes;
  - Vitest for the request and decision states and each refusal by code;
  - `make check`.

### Wave A5c (added 2026-11-20)

The user answered the open questions on 2026-11-20:
- **Step-up:** a role that needs step-up never opens by default at sign-in (AN-045).
- **AN-090 starts without AN-035.** The product ships with the STIX/TAXII import (`taxii-cti`). A real product such as OpenCTI runs beside KNOTS, outside the repository. AN-035, the OpenCTI profile in KNOTS's compose file, is set aside, not built. Later demos of other real products may sit beside KNOTS the same way.
- **K7:** an audited waiver of the read shadow for a version that changes its endpoint (AN-048).
- **`cid` for `dpo-eu`,** with `cid.reveal` on their own breach tickets (AN-046).
- **A `cid`-cleared Insider Risk investigator,** and a case is never classified below its trigger (AN-047).
- **Case ids in Markdown** stay plain text for everyone (AN-023's choice, confirmed).
- **The logged follow-ups** run as this wave (AN-049 to AN-052).

AN-046 and AN-047 both change the realm, the cast lists and the analyst rbac version, so AN-047 starts after AN-046 has merged. AN-051 starts after AN-046 too (both touch `breaches/`). The others are independent. AN-090 comes after this wave.

**The analyst rbac version.** AN-045, AN-046 and AN-047 may change `config/rbac/next/`. On knots-test, C14 is promoted after its shadow window (from the reset of 2026-11-19 21:39). The analyst version's own window starts only after this wave has merged, so it runs once.

#### AN-045 No role that needs step-up opens by default at sign-in

- **Added 2026-11-20.** AN-040's finding: `activation.yaml`'s `defaultOrder` opens the first eligible role. For a person whose only business role is `approver` (the four DPOs, sbrunner), that is `approver`, which is in `stepUp`. Their decisions then pass with only the sign-in MFA, so ADR 0028 Q5 (every decision of an `approver` needs step-up) holds only for people who activate `approver` themselves. The user decided: a role in `stepUp` never opens by default.
- **Build:**
  - at sign-in, the default role is the first eligible role of `defaultOrder` that is not in `stepUp`. If there is none, the session starts with no business role active: the person sees what an `employee` sees, plus the role switch;
  - activating a `stepUp` role works as today (step-up MFA, `maxDuration`);
  - the rule is in code, so no content can turn it off. A content version cannot make a `stepUp` role the default;
  - the web shows a session without an active role clearly ("Activate a role to work"), through the catalog;
  - the e2e and operator sign-ins of approver-only people activate `approver` with step-up, as the existing helpers do for other step-up roles. Nothing is loosened.
- **Owns:** decided with the design report (report first, under 300 words: where the default is chosen, what changes in auth, web, e2e helpers and operators, and any content change).
- **Acceptance:**
  - for every role in `stepUp`: a person whose only eligible business role it is signs in with it inactive (test per role);
  - sbrunner and the four DPOs: no `approver` at sign-in; after activation with step-up their decisions pass (tests); without activation every decision route answers as for a non-approver (tests);
  - people whose default is not a `stepUp` role are unchanged (the existing auth tests pass unchanged);
  - the specs and operators that sign in approver-only people are updated (written, not run; AN-090 runs them);
  - `make check`.

#### AN-046 `cid` clearance and the CID reveal for `dpo-eu`

- **Added 2026-11-20.** AN-011 and AN-015: nobody holds `cid.reveal` on a `data_breach` ticket. The EU subsidiary's DPOs cannot assess the client-identifying breach SEC-BRC-48226, so its story stops in assessing and its CID-cleared steps are switched off. The user decided: `dpo-eu` gets `cid` clearance and `cid.reveal` on their own breach tickets.
- **Build:**
  - a bound approver's `cid` clearance counts only for their DPO team's breaches; their general `cid.reveal` and unmasked general reads stay denied, so parent incidents stay masked. General approvers and data owners are unchanged (corrected 2026-11-21: no ceiling for `approver` exists today, and a general one would remove the baseline's data-owner flows on `cid` items, which nobody decided);
  - `cid.reveal` on a `data_breach` ticket for the controller's DPO team only, through the analyst rbac version; every reveal is a sensitive read with its audit record (NFR-06, NFR-07);
  - the realm gives `dpo-eu`'s people the `cid` clearance attribute. `dpo-ch` stays as it is unless the issue's evidence shows the Swiss DPO needs it too (report first);
  - SEC-BRC-48226's CID-cleared steps are switched on, so the story runs to its end; spec 22 follows it;
  - the guardrails and the impact report show exactly who gains (sbrunner gains nothing).
- **Owns:** decided with the design report (report first, under 300 words: policy ceiling, content, realm, seed story, spec 22).
- **Acceptance:**
  - a `dpo-eu` DPO reads 48226's CID fields after a reveal (audited) and assesses it (tests);
  - a `dpo-ch` DPO, a general `approver`, the auditor and the admin see the CID masked (tests);
  - the analyst version's exact tables state the new rules by person (as `test_analyst_rules.py` does);
  - the impact report lists exactly the `dpo-eu` people as gaining;
  - `make check`; spec 22 written, not run.

#### AN-047 A `cid`-cleared Insider Risk investigator, and a case never below its trigger

- **After:** AN-046 merged.
- **Added 2026-11-20.** AN-026's finding F1: the API accepts a case classified below its trigger, but ADR 0029 says a case is `cid` when its evidence holds CID (SEC-INC-48198's client list). Spec 23 therefore opens its case as `confidential`. The user decided: add a `cid`-cleared investigator, and refuse a case below its trigger.
- **Build:**
  - **a new demo person:** `analyst_l2` in `insider-risk` with the `cid` clearance. The login and name are fictional and unique across the realm and `org.py`. Add them to the cast lists (`coherence.py`, `test_realm.py`, `e2e/src/users.ts`);
  - **the floor:** `openInsiderCase` and every change of a case's classification refuse a classification below the trigger's: a signal's ticket, an incident, or a whistleblowing report's declared classification. The refusal is a 422 with its own code (report the exact code). A new case from a `cid` trigger is `cid`;
  - **spec 23:** the new investigator opens the case on SEC-INC-48198 as `cid`; pfrei's existing steps stay where they fit. Add AN-044's whistleblowing start (the team asks Legal on SEC-ITP-48201, ylang approves with a note, the team starts the investigation). Fix the comment at line 38 (`/legal-holds` now has a menu entry);
  - **the cases page** (AN-041) shows the team's name, not its id.
- **Owns:** decided with the design report (report first, under 300 words).
- **Acceptance:**
  - a case below its trigger is refused on open and on reclassification, for every trigger kind (tests);
  - a case at or above its trigger passes (tests);
  - the new person reads and works `cid` cases of `insider-risk` only (tests);
  - the cases page shows the team name (Vitest);
  - `make check`; spec 23 written, not run.

#### AN-048 An audited waiver of the read shadow for a version that changes its endpoint

- **Added 2026-11-20.** AN-039 found that no TAXII notebook version that changes its endpoint can be promoted. The read shadow (ADR 0018 K7, `apps/worker/src/vibesoar_worker/kernels/shadow.py`) runs the candidate on the PROD instance, where one of the two versions is always refused. This blocks the runbook's "a TAXII server of the bank's own" and wiring the test host to an external CTI platform. The user decided: an audited waiver.
- **Build:**
  - **ADR 0018:** an amendment to K7, the user's decision of 2026-11-20, with its conditions;
  - **when a waiver may apply:** only when the candidate's endpoint (instance base URL or API root) differs from PROD's. The version still passes its TEST stage and every other gate;
  - **who decides:** four eyes. The requester gives a reason; a second person with the promotion right approves; requester ≠ approver, and admins never approve their own (NFR-05);
  - **the record:** one audit record and one activity entry per request and per decision. The version's evidence shows "read shadow waived" with the reason and both people, never "passed";
  - **deny by default:** no waiver for a version whose endpoint is unchanged, and no waiver of the write shadow or any other check.
- **Owns:** decided with the design report (report first, under 300 words: the ADR, the kernel, the gate, contracts, web).
- **Acceptance:**
  - a version that changes its endpoint is promoted after an approved waiver (test);
  - refused: the waiver for an unchanged endpoint, the requester approving, an admin approving their own, and a missing reason (tests);
  - the evidence and the activity show the waiver (tests, Vitest);
  - `make check`.

#### AN-049 The worker degrades by config domain

- **Added 2026-11-20.** AN-012 and AN-021: the worker's loader refuses every job when any config domain cannot load (`sla`, `compliance`, `privacy`, `insider`). FT-093 scoped this only for the API. NFR-12 asks that one outage degrades one part, never the whole.
- **Build:** a job binds the domains it needs. When a domain cannot load, only the jobs that need it are refused (with the same `config_unavailable` reason) and retried by the queue; every other job runs. `/readyz` and the metrics name the domain that is down. Fail closed: a job whose needs are unknown needs every domain.
- **Owns:** decided with the design report (report first; `core/` is a byte-for-byte copy of the API's `config_runtime.core`, so a change there is a contract diff for both).
- **Acceptance:**
  - for each domain: with it unloadable, a job that needs it is refused and retried, and a job that does not need it runs (tests);
  - a job whose needs are not declared is refused while any domain is down (test);
  - `/readyz` names the domain (test);
  - `make check`.

#### AN-050 The CTI read counts written

- **Added 2026-11-20.** AN-032: `cti.ingested` (ADR 0030 CT9) is defined in `vibesoar_connector_sdk/stix/counts.py`, but no read writes it, and `apps/api/src/vibesoar_api/cti/instances.py` says so.
- **Build:** each read of each collection of each instance writes its counts (names and counts only, no object content). The CTI sources page shows the last read's counts.
- **Owns:** decided with the design report (report first).
- **Acceptance:** a read writes exactly one `cti.ingested` with the right counts, including a read that fails part-way (tests); the page shows them (Vitest); `make check`.

#### AN-051 The breach notice clocks as data, and delay reasons for every statutory deadline

- **After:** AN-046 merged.
- **Added 2026-11-20.** AN-013: `breaches/workflow.NOTICE_RULES` names the two data-subject clocks (FADP Art. 24(4), GDPR Art. 34) in code, but NFR-13 says reporting regimes are data. AN-011: `422 delay_reason_required` applies only to the privacy regimes, and the web has no reason field.
- **Build:**
  - a `DeadlineRule` field marks a rule as satisfied by an approved notice, in the regime data, instead of `NOTICE_RULES`;
  - every late `statutory` submission needs its delay reason, for every regime (FINMA, ISG, DORA included);
  - the web's submission form has the reason field.
- **Owns:** decided with the design report (report first: contracts, `packages/compliance`, `breaches/`, `compliance/`, web).
- **Acceptance:**
  - removing `NOTICE_RULES` changes no breach test result (the existing tests pass unchanged);
  - a late statutory submission without a reason is refused for each regime (tests);
  - the form requires the reason when the deadline has passed (Vitest);
  - `make check`.

#### AN-052 The connector CA gaps

- **Added 2026-11-20.** AN-037's follow-ups:
  - connector-sdk's tests import `cryptography` without declaring it;
  - `/readyz` does not show the connector CA fingerprints;
  - connector and notebook scenario child processes get no `VIBESOAR_CONNECTOR_CA_FILE`.
- **Build:**
  - declare the dependency at the version already locked (exact pin);
  - `/readyz` shows each configured connector CA's SHA-256 fingerprint (public data, no key);
  - the child processes get the CA file setting as the parent has it.
- **Owns:** decided with the design report (report first).
- **Acceptance:** a scenario child process trusts the configured CA (test); `/readyz` shows the fingerprint (test); `uv lock --check` unchanged apart from the declaration; `make check`.

#### AN-053 Read traffic for a homelab shadow window

- **Added 2026-11-21.** On knots-test the shadow evaluation of rbac version 2 (C14) has run since the reset of 2026-11-19, but after 27 h it had counted only 193 of the 1000 decisions it needs (`VIBESOAR_CONFIG_SHADOW_MIN_DECISIONS`). An idle demo host makes few access decisions, so the window never closes. `docs/homelab.md` ("48 hours after a reset") assumes traffic that the homelab does not have. The analyst version's window will need the same traffic. The thresholds stay as they are: lowering them would weaken the gate.
- **Build:**
  - **a read-only operator** `e2e/operators/traffic.op.ts`: each demo person of `DEMO_USERS` signs in, activates a work role as the sign-in helpers do, and opens what they would read on a working day. That means their queues, a few tickets of each, the feed, their reports and their menu pages. It reads only: no click on a control that changes anything, no form submitted;
  - **a guard:** the operator fails if any request it makes is not `GET` or `HEAD`, apart from the sign-in itself and role activation with step-up. It asserts this from the browser's request log;
  - **a target** `make homelab-traffic ROUNDS=<n>` (default 1), with the homelab environment as `homelab-reset` sets it (passwords, one-time code seeds, the CA). It prints the decisions each running shadow evaluation has counted before and after, from the API (`listShadowEvaluations`; ids, counts and hours only);
  - **docs:** `docs/homelab.md` states the decision threshold beside the 24 h and how to reach it (`homelab-traffic`, about how many rounds). The 48 h line is corrected.
- **Owns:** `e2e/operators/traffic.op.ts` (new), `e2e/operators/README.md`, the `homelab-traffic` target in `Makefile`, `scripts/homelab/traffic.sh` (new), `docs/homelab.md` (section 12), their tests.
- **Acceptance:**
  - the guard fails a run that clicks a mutating control (a test with a deliberate `POST`);
  - one round raises a running shadow evaluation's decision count. Proven on a local e2e stack, with the stack's own low thresholds: the count rises, and the gate's shadow check passes afterwards;
  - no ticket, comment, approval or audit record other than sign-ins, reads of sensitive data and role activations is written by a round (test: the audit chain's new records are only of those kinds);
  - `make check`.

#### AN-054 A trigger raised to `cid` raises its insider case

- **Added 2026-11-21.** AN-047's follow-up. A case is never classified below its trigger, but the floor is checked only when the case is opened. When the incident that triggered a case is later raised to `cid` (a reclassification approved through `ticket.reclassify_decide`), the case stays `confidential`: its readers without `cid` clearance keep reading what is now client-identifying data. For a trigger outside KNOTS, the opener cannot declare a later rise either.
- **Build:**
  - when a ticket's classification rises and an open or closed insider case names it as trigger, the case rises to the same level in the same transaction (system scope, one audit record and one system activity entry on the case, `insider.case_raised` with the trigger's id and both levels);
  - for a trigger outside KNOTS, the case's investigator can raise the case with a note (never lower it; the existing reclassification refusals stay);
  - a case never falls when its trigger falls;
  - the case page shows that the classification came from the trigger and when.
- **Owns:** decided with the design report (report first: contracts, `insider/`, `tickets/` reclassification, the policy, web).
- **Acceptance:**
  - raising a `confidential` incident to `cid` raises every case it triggered, and a team member without `cid` reads the case masked from then on (test);
  - lowering the incident changes no case (test);
  - the raise writes exactly one audit record and one activity entry per case (test);
  - an outside trigger's case can be raised by its investigator, never lowered (tests);
  - `make check`.

#### AN-055 Read traffic on a host whose active rbac version gives a person no page

- **Added 2026-11-22.** AN-053's first run on knots-test (2026-11-22 00:17, checkout at main 42f37339, stack at 1e041bbb with rbac version 1 active) failed in round 1: `hbaer read no page of the sidebar` (`e2e/operators/traffic.op.ts` `workDay`). AN-053's contract diff 1 added hbaer, ylang, mkessler and the other people of `DEMO_USERS` without an operator login to `LOGINS`. Their roles come with the analyst rbac version, which knots-test has not promoted yet (it waits for C14, and C14 waits for this traffic). So under the active version these people have nothing to read, and the whole run fails before the rbac window gets its decisions.
- **Build:**
  - a person who has no business role under the active version (no active role other than the base one, and the work role is unconfigured or not eligible) and reads no page is reported by name in the log and in `var/demo-traffic-report.json` ("nothing to read under the active version"), and the round goes on;
  - a person who has an active business role and reads no page still fails the run, as does a round where nobody reads a page. The guard and the read-only check stay as they are;
  - the same rule in the operators' README.
- **Owns:** `e2e/operators/traffic.op.ts`, `e2e/operators/README.md`, their tests (`e2e/src/` helpers only if a pure function is added there, with its Vitest cases).
- **Acceptance:**
  - a pure function decides "no business role" from the role state alone (Vitest: base role only, unconfigured work role, active business role);
  - against a local stack where a person has only the base role, a round finishes and names them; a person with a business role and no page still fails (proof on an isolated slot, or a test with a stand-in);
  - `make check`.

#### AN-056 homelab-init shows new secrets only on a terminal

- **Added 2026-11-22.** `scripts/homelab/init.py` prints every newly generated secret once ("New secrets, shown this once": demo passwords, one-time code seeds, and environment secrets such as `VIBESOAR_WORKER_DB_PASSWORD`). That suits an operator at a terminal. But the runbook's upgrade runs `make homelab-init` inside a nohup deploy script, so the values land in a log file in the home directory. On knots-test, the deploy logs of 2026-11-16, 2026-11-19 and 2026-11-22 held a worker DB password, demo passwords and seeds (redacted by hand on 2026-11-22). NFR-08: secrets are never logged.
- **Build:**
  - new values are shown only when standard output is a terminal (`isatty`). Otherwise the output names each new secret (the key or the demo login, never the value) and the 0600 file that holds it;
  - an explicit `SHOW_SECRETS=yes` on a terminal keeps today's behaviour. Without a terminal, `SHOW_SECRETS=yes` is refused, so a log never gets the values;
  - `docs/homelab.md` and `docs/runbook.md`: the upgrade's deploy script must not need the values, and the operator reads new demo codes from the 0600 file.
- **Owns:** `scripts/homelab/init.py`, `scripts/homelab/tests/`, `docs/homelab.md` (the init lines), `docs/runbook.md` (the upgrade lines).
- **Acceptance:**
  - with stdout not a terminal, no generated value appears in the output, and each new secret is named (tests for env secrets, demo passwords and seeds);
  - on a terminal, the values are shown as before (test with a pseudo-terminal or a stand-in);
  - `make homelab-test` and `make check`.

#### AN-057 The review diff test waits for the request it checks

- **Added 2026-11-22.** `apps/web/src/config/review.test.tsx` "compares against another version from the URL" failed under load in two merge-queue runs (AN-047 on 2026-11-21, AN-090 step A on 2026-11-22) and passed alone each time. The page's heading comes from the version, so the assertion on the `?against=1` request could run before the request left.
- **Build:** the test waits for the request (`waitFor`). It still fails when the page never asks for the other version.
- **Owns:** `apps/web/src/config/review.test.tsx`.
- **Acceptance:** `make check`.

#### AN-065 e2e sign-ins use the stack's own one-time code seeds

- **Added 2026-11-23.** `make demo-breaches` on knots-test failed twice at nmarti's sign-in with "Invalid authenticator code". `e2e/src/users.ts` read the homelab's generated passwords (`KNOTS_DEMO_PASSWORDS_FILE`) but always answered the realm export's published TOTP seed; only `e2e/operators/session.ts` read `KNOTS_DEMO_TOTP_FILE`. `breaches.op.ts` signs its first people in through `src/people.ts`, so it could never run on a stack with generated seeds. The e2e slots use the published seeds, so AN-090 did not see it.
- **Build:** `totpSeed` reads `KNOTS_DEMO_TOTP_FILE` when it is set; a login missing there fails, naming the login only.
- **Owns:** `e2e/src/users.ts`, `e2e/src/users.test.ts`.
- **Acceptance:** unit tests; `make check`; `make demo-breaches` signs everyone in on knots-test.

### Wave A6

#### AN-090 The run's proof, docs and security review

- **After:** everything else merged.
- **Build:**
  - **on slot 2:** live reset, the full e2e suite (with specs 22, 23, 24, the updated 13 and 20), `demo-play` 0 failed, `demo-showcase`, `vs-audit verify`;
  - AN-035 is set aside (the user, 2026-11-20): the OpenCTI profile items below are reported as not built, and the summary says so. A real OpenCTI beside KNOTS is outside the repository;
  - **the security review** of the new surface, with no open High or Medium:
    - the breach routes and their four-eyes;
    - the group-bound `approver` guard (a DPO approver deciding outside the DPO steps);
    - the register export;
    - the insider stub, case and identity levels;
    - the pseudonymising serializer and every path of AN-023;
    - the reveal and its expiry;
    - the `SECURITY DEFINER` functions;
    - legal holds against every delete path;
    - the STIX parser (untrusted input, size and depth limits);
    - TLP handling;
    - the sighting leak check;
    - the OpenCTI profile (EE controls, telemetry, the internal network, no SSO);
  - **the threat model:** new rows (`AN-T1` …), at least:
    - the pseudonymisation residual (the trigger's readers already saw the subject);
    - reveal abuse by collusion of HR and Legal;
    - KNOTS Simple UEBA's legality as an open risk (ADR 0029 Q7), citing the legal check of 2026-11-16 (no contract clause makes it lawful; the defensible conditions; profiling, retention and employee involvement open for Legal);
    - insider cases for the EU subsidiary under the Swiss rules: a production use needs that country's check first (GDPR Art. 88 national rules, e.g. a German works agreement under §87(1) Nr. 6 BetrVG), not verified (ADR 0029 Q5);
    - a DPO approver deciding an action run or an access session (the guard of ADR 0028 PD7 as the control);
    - the DPO without a veto on the `privacy` method (ADR 0028 Q6, accepted by the user);
    - STIX parser denial of service;
    - a CTI platform accepting a push from a writer it should refuse (observed in the OpenCTI spike, 2026-11-16): one low-privilege writer identity per push collection as the control, and a sighting counted `published` only after it is read back;
    - a TLP:RED object slipping through;
    - a sighting disclosing internal data;
    - OpenCTI EE activated by an admin;
    - OpenCTI telemetry on an air-gapped site;
    - OpenCTI's UI without SSO;
  - **demo steps** in `docs/demo-script.md` and `docs/customer-demos.md`:
    - add-on H: the DPO assesses the mailbox breach of `SEC-INC-48213`, signs off, the FADP report is approved four-eyes and recorded; the register shows the misdirected statement as documented, not reported;
    - add-on I: Insider Risk opens a case from the DLP incident; the SOC sees only the stub; HR and Legal reveal the subject to P. Frei; the legal hold freezes the evidence; an attempt from a UEBA score is refused;
    - add-on J: the TAXII feed brings the C2 indicator and the 7-Zip advisory; the analyst reports a sighting back after one approval;
  - **the runbook warnings** in `docs/runbook.md`: KNOTS Simple UEBA must be cleared with Legal, the DPO and the employee representatives before production (ADR 0029 Q7, with the legal check's conditions); insider cases for an EU subsidiary need that country's check first (ADR 0029 Q5);
  - **`ANALYST_SUMMARY.md`:** the proof's results, the user's decisions on the three ADRs (2026-11-16), Legal's answer on OpenCTI or that it is pending, what is `validated: false` and who must validate it, the follow-ups.
- **Owns:** `e2e/` (restoring the demo only), `docs/threat-model.md`, `docs/runbook.md` (the two warnings only), `docs/customer-demos.md`, `docs/demo-script.md`, `ANALYST_SUMMARY.md`.
- **Acceptance:** the proof's results in the summary; every finding fixed with a test or accepted as Low with a reason.

### Wave A7 (added 2026-11-23)

The open items of AN-090's summary (`ANALYST_SUMMARY.md`, "Still open from step B" and "Follow-ups still open on `main`") that a bank's DPO, internal audit or SOC would notice. They are independent of each other. Every issue reports its design first (under 300 words: what changes, the Owns it needs, the tests) when its Owns below is "decided with the design report", or when the issue finds that it needs a path outside its Owns.

#### AN-058 A DPO reads their breach's parent incident, masked

- **Added 2026-11-23.** ADR 0028 PD7 and `policy_set.py`: a DPO reads the incident their breach comes from, read only, CID masked, through `Resource.breach_children`. No ticket loader sets it, so the DPO gets 403 on the parent incident and the breach page cannot link to it (AN-013 follow-up, seen again in AN-090 step B).
- **Build:** the ticket loader fills `breach_children` with the scope of each `data_breach` child (its assignment group and assignee), in the same query style as the provenance links in `tickets/service.py`. Every loader that builds a ticket `Resource` for an authorization decision (single read, lists, search, the activity feed) gets it, or the report names the ones that do not need it and why.
- **Owns:** `apps/api/src/vibesoar_api/tickets/`, `apps/api/tests/tickets/`; anything else through the design report.
- **Acceptance:**
  - a `dpo-ch` DPO reads the parent incident of their team's breach masked, with the sensitive-read audit record (tests);
  - the same DPO reads no other incident, and reveals nothing on the parent (tests);
  - a DPO of the other team gets 403 on that parent (tests);
  - the breach page's link to its incident works for the DPO (web test, if the web needs a change);
  - `make check`.

#### AN-059 A breach that needs no notice stops its data-subject clocks

- **Added 2026-11-23.** AN-011 follow-up: when the assessment decides that no notice to data subjects is needed, the compliance views still show the GDPR Art. 34 and FADP data-subject clocks as running, so the DPO's dashboard shows a breach as overdue that the bank lawfully decided not to notify. The closure counts the dispensation already; the views do not. There is also no `breach.closed` event: closing is a plain `ticket.transitioned`, so the register and the reporting views cannot tell a closed breach from any other transition (AN-013 follow-up).
- **Build:** the obligation's data-subject deadlines carry the dispensation (status `not_required`, with the assessment's reason and who decided it), and every compliance view shows them that way. A `breach.closed` domain event with its activity entry and audit record.
- **Owns:** decided with the design report (compliance views, breaches module, contracts).
- **Acceptance:**
  - a breach assessed "no data-subject notice" shows its data-subject clocks as not required, with the reason, in the obligation, the dashboard and the export (tests);
  - the regulator clocks are unchanged (tests);
  - closing a breach writes one `breach.closed` activity entry and one audit record (tests);
  - `make check`.

#### AN-060 The breach register's discovery date can be corrected, and its filters run on the server

- **Added 2026-11-23.** AN-014 follow-up. `discoveredAt` starts the clocks of every regime that counts from awareness, but the breach page does not show it and nobody can correct it. When the DPO learns that the bank knew earlier, the deadlines stay wrong. The register's filters run in the browser, so a large register loads in full.
- **Build:**
  - the breach page shows `discoveredAt`;
  - a correction form (`correctBreachDiscoveredAt`) for the controller's DPO team takes a reason, needs four-eyes, recomputes the deadlines and keeps the earlier value in the activity entry;
  - the register's filters (controller, state, regime, overdue, period) are query parameters, paged on the server.
- **Owns:** decided with the design report (breaches API, the breach web pages, contracts).
- **Acceptance:**
  - a correction to an earlier date moves the deadlines and can make a submission late (tests);
  - a correction without a second approver does not apply (tests);
  - a correction without a reason is refused (tests);
  - the register answers a filtered page without loading every breach (tests);
  - `make check`.

#### AN-061 A reveal holder downloads the case's files, and every download is a sensitive read

- **Added 2026-11-23.** AN-022 and AN-025 follow-up. An insider case lists its evidence files, but no route serves their bytes, so the investigator with an approved reveal has to fetch evidence outside KNOTS. That leaves no trail, and the trail is what Legal and the employee representatives rely on.
- **Build:**
  - a download route for a case file, for the holder of an approved reveal on that case while the reveal runs, and for nobody else;
  - each download writes a sensitive-read audit record and an activity entry naming the file;
  - the file is served from the evidence store with its stored hash checked first, as `attachment`, with no inline rendering;
  - legal hold does not block reading.
- **Owns:** decided with the design report (insider cases API, its web page, contracts).
- **Acceptance:**
  - the reveal holder downloads the file with its hash checked, plus an audit record and an activity entry (tests);
  - the team without a reveal, HR, Legal, the auditor and the admin are refused (tests);
  - after the reveal ends, the holder is refused too (tests);
  - a file whose stored hash does not match is refused and reported (tests);
  - `make check`.

#### AN-062 The CTI read resumes from the collection's cursor, and the bank's TLP mapping reaches Silver

- **Added 2026-11-23.** AN-032 and AN-038 follow-ups.
- **The cursor:** the scheduled TAXII read starts from the last read's start minus 300 s, not from `Collected.cursor`. Objects added late to the server, outside that window, are never read.
- **The TLP mapping:** `config/detection/cti.yaml`'s TLP mapping never reaches the Silver notebook, whose `tlp_classification` stays `{}`. Only the built-in floor applies, so a bank that raised TLP:GREEN to `confidential` still stores it as `internal`.
- **Build:** the read resumes from the stored cursor (`added_after` from the last page's `X-TAXII-Date-Added-Last`), and the active `cti.yaml` passes its TLP mapping to the Silver run.
- **Owns:** decided with the design report (`apps/worker/src/vibesoar_worker/cti_indicators/`, the TAXII connector, the Silver notebook and its pinned hash).
- **Acceptance:**
  - an object added inside the old gap is read on the next run (tests);
  - a read that is repeated stores nothing twice (tests);
  - with `green: confidential` in `cti.yaml`, a GREEN indicator lands as `confidential` (tests);
  - the floor still applies when the mapping is lower (tests);
  - `make check`.

#### AN-063 Internal audit's sidebar groups HR and Legal correctly, and the masked reason shows the catalog's text

- **Added 2026-11-23.** AN-090 step B: in internal audit's sidebar, HR Employee Relations and Legal show under "Detection and response". The masked reason of a `cid` case reads the API's English marker ("[CID masked] Readable with the case's clearance only.") where the web should show the catalog's translated message (NFR-14).
- **Build:**
  - the sidebar's grouping follows the queue's capability;
  - the API marks a masked field with a flag in the contract (a `masked` field next to the text); the web shows the catalog's message for it and stops comparing strings (`readsMasked` in `insider/model.ts` uses the flag).
  - the ticket page offers Watch only where the API allows it: a DPO who reads an incident only as their breach's parent gets 403 `breach_parent_read_only` (AN-058), so the button must not show for them (added 2026-11-23).
- **Owns:** decided with the design report (the web shell and the insider pages, contracts for the flag).
- **Acceptance:**
  - the auditor's sidebar shows HR and Legal in their own group (web test);
  - a masked reason shows the catalog's message in English and in the German catalog (web test);
  - `worksCase` reads the flag (web test);
  - `make check`.

#### AN-064 A suppression answers 404 right after its creation under load

- **Added 2026-11-23.** AN-090 step B, run 3: `21-suppressions` once got 404 when it read a suppression right after creating it. It did not happen when the spec ran alone. Either the create answers before its commit, or the read goes to a stale view.
- **Build:** reproduce it with a test that creates and reads back in a loop under the worker's review sweep, find the cause, and fix it. If the cause is not found, report what was ruled out and what the test showed, and change nothing.
- **Owns:** `apps/api/src/vibesoar_api/suppressions/`, `apps/api/tests/suppressions/`; anything else through the design report.
- **Acceptance:** a test that failed before the fix passes 200 times in a row; `make check`.

#### AN-066 Every changing route commits before it answers

- **Added 2026-11-23.** AN-064 found the cause of the suppression 404: `kernel/db.py`'s `get_session` commits only after the response has been sent. So a 201 can reach the client before its `COMMIT`. A second connection then misses the row, and if the commit fails, the client was told about a change, and its audit record and activity entry, that never existed (NFR-06). Routes that return sensitive data commit early by hand (VS-012 review M2), and BD-011 and BD-012 fixed the same race for notebooks. AN-064 fixes the suppression routes only. Its report carries the analysis for this issue.
- **AN-064's analysis:**
  - **How many routes:** 149 routes with a changing method take `get_session`, 144 of them through `get_authorized_session` and 5 directly. About 77 have no commit of their own: tickets 16, insider cases 14, breaches 10, identity 9, firewall 7, and the rest. No route streams its response.
  - **The likely mechanism is `Depends(..., scope="function")`.** FastAPI 0.143.1 runs a function-scope teardown after serialization and before the response is sent, so a failed commit becomes a 500. It has to be set at both ends of the chain: `get_authorized_session` takes `Depends(get_session, scope="function")` and `SessionDep` takes `Depends(get_authorized_session, scope="function")`. The 6 direct `Depends(get_session)` uses need it too. Otherwise FastAPI raises `DependencyScopeError` at startup.
  - **Pitfall:** the scope is part of the dependency cache key. A route that mixes scopes silently gets two sessions, and its transaction splits in two. The sweep test or a startup check must catch that.
  - **Rejected alternatives:**
    - A commit in `contract_route`: the decorator would have to find the request's session, and it misses routes defined outside it.
    - Middleware that holds the response back: it cannot see the session, it buffers bodies, and a rollback after an error answer is fragile.
  - **Sweep test idea:** in the ASGI send hook, on the last body chunk, run `SELECT pg_current_xact_id_if_assigned()` on the request's own session. If the result is not null, an uncommitted write is still open, and the test fails naming the operation id. The hard part is a 2xx fixture for every route; the demo seed can provide one.
- **Build:** every route that changes something commits before its response leaves, through one mechanism in the kernel or the authorization session, not route by route. A sweep test over the routes in `packages/contracts` fails when any changing route answers before its commit. A failed commit answers 5xx and the client never sees a success.
- **Owns:** decided with the design report (`apps/api/src/vibesoar_api/kernel/`, `authz/rls.py`, the sweep test; any module only where the mechanism needs it).
- **Acceptance:**
  - the sweep test fails on main and passes after the fix (tests);
  - a commit that fails after the route returned answers 5xx, with no audit record and no activity entry (tests);
  - the latency benchmarks stay within their budgets;
  - `make check`.

#### AN-067 The breach demo runs on the homelab

- **Added 2026-11-23.** `docs/homelab.md` says to run `make demo-breaches` once C14 is in PROD. On knots-test it fails at its first step: `scripts/demo_config.py --breach-rules` (called by `e2e/src/breachRules.ts`) needs PostgreSQL, and the homelab publishes it only through the reset tunnel that `make homelab-reset` opens (127.0.0.1:`KNOTS_RESET_PG_PORT`). The orchestrator ran it by hand with `reset_tunnel_up`, `export_reset_env` and the seed files, as `scripts/homelab/reset.sh` does.
- **Build:** `make homelab-demo-breaches` opens the reset tunnel, exports what `reset.sh` exports (the CA, the password and seed files, the reset environment), runs `breaches.op.ts` and removes the tunnel on every exit. It also sets `DEMO_CONTENT_PUSH` as `demo_reset.sh` builds it. Without it, `e2e/src/content.ts`'s `pushCommand()` falls back to passing `DEMO_COMPOSE_OVERLAY`, a `:`-separated list, as a single `-f`, and the push fails. Fix that fallback too: split on `:` as `demo_reset.sh` does, with a unit test. Any other homelab step that needs the database gets the same treatment, or the report names it. `docs/homelab.md` names the new target.
- **Owns:** `scripts/homelab/`, `Makefile` (the one target), `docs/homelab.md`, `e2e/src/content.ts` and its test.
- **Acceptance:** homelab tests for the target (the tunnel is up during the run and removed after, on success and on failure); `make check`.

#### AN-068 A reviewer finds every sensitive read in the audit export, and the threat model names the case file download

- **Added 2026-11-23.** AN-061's report names two gaps.
  - The audit export (`vs-audit export` and the export routes) pages by sequence number and has no filter for sensitive reads. To list every `insider.file_read` and `*_read` record of a period, a reviewer has to export everything and filter it outside KNOTS.
  - `docs/threat-model.md` has no row for the insider case file download (AN-061).
- **Build:**
  - The export takes an optional filter: action kind `read` (the `_read` convention of `e2e/src/readGuard.ts`), action, resource and period. The filter only narrows the records exported; each record's hash and chain fields stay as stored, so `vs-audit verify` still checks the records it gets. The export's own audit record names the filter.
  - The threat model gains a row for the download. Its threats: exfiltration by a reveal holder, cross-site triggering, file names leaking, a file changed after it was stored. Its controls: AN-061's checks, each with the test that proves it.
- **Owns:** `packages/audit/` (the export and its CLI), the export route in `apps/api` if it takes the filter, `docs/threat-model.md`.
- **Acceptance:**
  - A filtered export holds exactly the matching records, and verifying them passes (tests).
  - The export's audit record names the filter (tests).
  - `make check`.

#### AN-069 An unhandled error leaves no database text in the server log

- **Added 2026-11-23.** AN-066's report: Starlette's `ServerErrorMiddleware` re-raises after the generic 500 is answered, so uvicorn logs the full traceback. For a database error that traceback carries the error text, including a constraint's DETAIL, which can hold row values (NFR-07, NFR-15). It was true before AN-066, for every unhandled error.
- **Build:**
  - Unhandled errors are logged once, by KNOTS, as a structured line with the exception class and the request id, never the message, the SQL or the parameters. Uvicorn's own error logger does not repeat the traceback for them.
  - The structured line keeps enough to find the cause: the exception class chain and the code location (module and line), without values.
- **Owns:** `apps/api/src/vibesoar_api/security/` (the unhandled-error handler) and `apps/api/src/vibesoar_api/__main__.py` with `security/settings.py` (uvicorn's arguments and log config).
- **Acceptance:**
  - A test raises a database error carrying a marker value in its DETAIL through a real uvicorn server and captures every log line of the process: the marker appears in none of them, and exactly one line names the exception class (tests).
  - The 500's body stays the generic body (tests).
  - `make check`.

#### AN-079 Breaches and tickets say which fields are masked, so the web stops comparing strings

- **Added 2026-11-23.** AN-063's follow-up. Insider objects now carry a `masked` flag, but breaches and tickets still mark masked text with the marker alone, and the web's ticket pages find it with `isCidMasked`, an exact match on `[CID masked]` (NFR-07).
- **Build:**
  - breaches and tickets carry `maskedFields: list[FieldName]`, set only where a value was replaced for this reader;
  - the web reads the list, never the text; `isCidMasked` goes away;
  - the marker text stays for API clients that read it.
- **Owns:** decided with the design report (the tickets and breaches views in `apps/api`, the web's ticket and breach pages, contract diffs).
- **Acceptance:**
  - a reader without need to know gets the field names of every replaced value, a cleared reader an empty list (tests);
  - a ticket whose real text equals the marker shows as text (tests);
  - no web module compares a value with the marker (a test over the source);
  - `make check`.

#### AN-080 No log line of the API, the worker or the startup carries a value: the DSN, job arguments and background task errors

- **Added 2026-11-23.** AN-069's report (items 4 and 5). AN-069 cleaned the request path; these remain.
  - A mistyped database URL without a host part (`postgresql://user:<password>/db`) makes SQLAlchemy read the password as the port, and the lifespan traceback prints it (`invalid literal for int()`), through `uvicorn.error`'s "Application startup failed" (NFR-08).
  - The worker: procrastinate logs a failed job at ERROR with the full traceback (the database error text), the job's task arguments and up to 250 characters of its result (NFR-07, NFR-15).
  - `asyncio`'s "Task exception was never retrieved" and "Exception in callback" print the full traceback and message for any fire-and-forget task.
  - `sqlalchemy.pool` logs reset and close errors with the driver's text. The API configures no root handler, so WARNING and above reach stderr through Python's `lastResort`.
- **Build:**
  - the database URL is parsed and checked at settings load, and a malformed one is refused with a message that names the part that is wrong, never the value;
  - one logging setup shared by the API and the worker: every handler renders through the same value-free formatter (class chain, `module:line`, ids), procrastinate's job failure line carries the task name and job id only, and an `asyncio` exception handler logs the class chain;
  - startup and shutdown errors are still logged, by class and reason code.
- **Owns:** decided with the design report (`packages/db` settings or engine, the API's and the worker's logging setup, `apps/api/src/vibesoar_api/security/` only where it shares AN-069's formatter).
- **Acceptance:**
  - a mistyped URL holding a marker password starts nothing, and the marker appears in no line of the process (tests);
  - a worker job failing with a database error whose DETAIL and arguments hold a marker logs exactly one line, without the marker (tests);
  - a failed fire-and-forget task logs its class and no message (tests);
  - startup errors are still logged (tests);
  - `make check`.

#### AN-081 A submission made late by a discovery correction carries the reason for its delay

- **Added 2026-11-24.** AN-060's report. A correction of `discoveredAt` to an earlier time can turn a sent submission `late`; the register then shows it late without a reason for the delay, which a regulator asks for (FINMA, DORA and the FADP all expect the reason for a late report).
- **Build:**
  - when an approved correction makes a sent submission late, the obligation asks for a delay reason (`delayReason`, the field a late submission already has) from the controller's DPO team;
  - until it is given, the register and the breach page show the submission as "late, reason missing", and closing the breach is refused (`delay_reason_missing`);
  - the reason is one audit record and one activity entry, CID masked like the other breach texts.
- **Owns:** decided with the design report (the breaches API and pages, contract diffs).
- **Acceptance:**
  - a correction that makes a submission late asks for its reason, and closing waits for it (tests);
  - a correction that leaves every submission on time asks for nothing (tests);
  - `make check`.

### Wave A8 (added 2026-11-23): lint rules

The user's request of 2026-11-23: write lint rules that make AI-written code better, above all for the content bank teams write (playbooks, notebooks, connector scripts, detection rules). The idea comes from Lauren Tan's talk "All Code Is Slop (Except Mine)":
- turn every mistake an agent repeats into a deterministic check, or design the wrong choice away, instead of adding a line of prose;
- stop the bleeding first (the rule now, the cleanup after);
- one paved road per pattern.

The user decided on 2026-11-23:
1. **Severity decides.**
   - A finding of a *blocking* rule (security or safety) refuses promotion to PROD. Only an audited waiver lifts it: a second approver, a reason, an expiry, and scoped to one rule at one location of one content hash, like K7.
   - A *warning* rule shows in the editor, the capability page and the promotion card, and never blocks.
2. **No comments, except in exceptional cases.**
   - The code must be clear enough on its own, for the model and for people: clean code, names instead of comments.
   - A comment is allowed only for a workaround or to describe an external dependency.
3. **A bank adds its own lint rules as configuration data,** a new config domain `lint`, with the usual TEST, shadow and four-eyes promotion (rules are data, like NFR-13).

What exists (the orchestrator's survey on 2026-11-23):
- `packages/knots-sdk/src/knots/notebook.py` `Notebook.lint()` / `_flow_lint()` / `problems()` is an AST check: syntax, magics, the import allowlist, `FORBIDDEN_KNOTS`, declared requests and datasets.
- Its messages name a location and a code, but never the fix. Examples: "import outside the allowed modules" names neither the module nor the allowed set; the connector refusals CG1–CG19 give a path and a code.
- Ruff never runs on customer content: `capabilities/ruff.toml` and `flows/ruff.toml` only cover the copies in the repository.
- Flow sync (`apps/api/src/vibesoar_api/flows/service.py::_sync_flow`) does not lint the code, and connector action scripts get no static check.
- In the repository's own code, `lint-bans` and a dozen AST architecture tests enforce some rules. Many CLAUDE.md rules are prose only (section "Gaps" below each issue), and semgrep is not part of `make check`.

**Every rule in this wave (the paved road):**
- One rule id (`KL-<n>` for content rules, `VL-<n>` for repository rules), a severity and a one-line title.
- A message in three parts: what is wrong, **what to write instead**, and the path of a good example in the repository. A message never quotes a value from the content: no data, no secret, no indicator.
- An entry in the generated catalog `docs/lint-rules.md`: why the rule exists (the issue or incident it came from), a bad and a good example, and its severity. A test fails when the catalog and the code disagree.
- A test with one bad and one good example. The good example is the paved road.

#### AN-070 The content lint: one engine, rules with ids, messages that say what to write instead

- **Build:**
  - A pure lint engine in the SDK (`packages/knots-sdk/src/knots/lint/`), without I/O. It takes a notebook, a connector action script or a legacy flow and gives back findings: rule id, severity (`blocking` | `warning`), cell or line, message and example path.
  - The existing checks of `notebook.py` become rules of that engine, with their codes kept as aliases so the stored refusals still read. The import rule names the module it refused and the allowed set (module names are code, not data).
  - The catalog `docs/lint-rules.md` is generated from the rules (`uv run vs-lint catalog`), with a test that it is current.
  - `Notebook.lint()` keeps its signature and returns the same blocking set. Nothing that passes today fails, and nothing that fails today passes.
- **Owns:** `packages/knots-sdk/src/knots/lint/`, `packages/knots-sdk/src/knots/notebook.py`, their tests, `docs/lint-rules.md`, the `vs-lint` entry point (a contract diff for `pyproject.toml`).
- **Acceptance:**
  - Every existing lint test passes unchanged.
  - Every rule has a bad and a good example test.
  - No message quotes a value from the content (a test feeds secrets and indicators and checks every message).
  - The catalog test.
  - `make check`.

#### AN-071 The lint runs wherever content enters, and blocking findings refuse promotion

- **Build:**
  - The engine of AN-070 runs at sync for notebooks, legacy flows and connector content. This closes `_sync_flow`'s gap.
  - It also runs in the editor's `make nb-test` and in its Claude hook (`infra/editor/claude/knots_claude/`), so the authoring agent sees the message, and the fix it names, right after each edit.
  - The findings are stored per content hash and shown on the capability page and on the TEST card, with the fix text (i18n catalog).
  - The promotion gates (`notebook_promotion_allowed`, `promotion_allowed`, `connector_promotion_allowed`) refuse while a blocking finding has no waiver.
  - **The waiver:** for one rule at one location of one content hash. It needs a reason and an expiry (at most 90 days), and a second person approves it (four-eyes: requester ≠ approver, an admin never for their own content). It is one audit record and one activity entry.
  - A new content hash drops every waiver; the finding is evaluated again.
- **Owns:** the sync and gate modules named, `packages/policy/` for the gate rule, the web capability page, the editor hook. Contract diffs for the finding and waiver models and routes.
- **Acceptance:**
  - A blocking finding refuses promotion (tests).
  - A waiver lifts it only for its rule, location and hash, only after a second approver, and only until its expiry (tests).
  - Warnings never block (tests).
  - The editor's hook prints the fix (tests).
  - `make check`.

#### AN-072 Safety rules for notebooks and connector scripts

- **Build** (rules in the engine of AN-070; the severity is given in brackets):
  - [blocking] A secret-like literal: a token, a password, a private key, a connection string with a password. The message says to use the secrets provider (NFR-08).
  - [blocking] An IP, domain or hash literal in an act or decide stage. The message says it must come from the input or a parameter, never be hard-coded in the code that acts.
  - [blocking] A `knots.fetch` or request call inside an unbounded loop (`while True`, or recursion without a limit). The message says to page with the SDK's cursor.
  - [blocking] Data written to a log or `print`. The message says to use `knots.log` with field names only (NFR-15).
  - [blocking] A bare `except` or `except Exception` that swallows the error. The message says to let it raise, or catch the SDK's named errors.
  - [warning] `time.sleep`.
  - [warning] A function longer than 60 lines, or nesting deeper than 4 levels. The message says to split the step into named functions (clean code).
  - [warning] Ruff's security and bug subsets (S, B, ASYNC, SIM), run in-process on the code cells and scripts, offline and pinned. Their findings become warnings with ruff's code. The few that are security relevant are raised to blocking, and the issue names them.
- **Owns:** the new rule modules in `packages/knots-sdk/src/knots/lint/` and their tests.
- **Acceptance:**
  - A bad and a good example per rule.
  - Every shipped notebook and connector of the repository passes, or the report lists each finding and its fix (fixed in this issue when it is inside Owns, otherwise a contract diff).
  - `make check`.

#### AN-073 Playbook and detection rule lint

- **Build:**
  - **Playbook YAML** (`apps/worker/src/vibesoar_worker/playbooks/`, through the engine's YAML front end):
    - [blocking] A step with a `high` or `critical` action has no approval.
    - [blocking] A destructive action (`supportsDryRun`) has no dry-run preview before it (NFR-16).
    - [blocking] A blast radius is a literal instead of `{{ config.<name>Limit }}`.
    - [blocking] A step cannot be reached.
    - [warning] An input that no step uses, or an output that no step reads.
    - [warning] A branch without a scenario.
  - **Detection rules** (`flows/simple-detection/rules/*.yaml` and the Sigma-style rules of `capabilities/detection/`):
    - [blocking] A rule without `level`, without an ATT&CK tag, or without a test.
    - [warning] A bare `*` wildcard on a whole field.
    - The `flow_rules.py --check` mirror and its "then run `ruff format`" step run automatically in the lint instead of by hand.
- **Owns:** the playbook and detection rule modules in `packages/knots-sdk/src/knots/lint/`, the playbook loader's call into it, `apps/worker/src/vibesoar_worker/detection/flow_rules.py`.
- **Acceptance:**
  - A bad and a good example per rule.
  - The shipped library passes.
  - `make check`.

#### AN-074 A bank's own lint rules: the config domain `lint`

- **Build:**
  - `config/lint/*.yaml` with `tests/*.yaml`, a declarative rule language with a closed set of kinds:
    - a forbidden import;
    - a forbidden call;
    - a forbidden literal pattern (a bounded regex, checked for catastrophic backtracking);
    - a playbook action that needs an approval or a dry run;
    - a required metadata field.
  - Each rule has an id `BL-<n>`, a severity and the three-part message.
  - **Guardrails:** a bank rule only adds; it never lowers or disables a KNOTS rule.
  - **Shadow:** the candidate rule set runs over PROD's content and reports how many findings it would add, per content item, before it may be promoted.
  - **Promotion:** four-eyes, through `config/gate.py`, like the other domains.
- **Owns:** `config/lint/`, the domain's schema and guardrails in `packages/policy/src/vibesoar_policy/config/`, its loader in the engine. Contract diffs for the config domain models.
- **Acceptance:**
  - A bank rule finds what it names (tests).
  - It cannot weaken a KNOTS rule (tests).
  - The shadow report (tests).
  - `make check`.

#### AN-075 No comments in the repository's code, except for a workaround or an external dependency

- **Build** (the user's decision 2 for KNOTS's own code):
  - A repository rule `VL-1`, in Python (an AST and token check in the new `packages/lint/`, run by `make lint`) and in TypeScript (an ESLint rule in the same package).
  - Only these comments are allowed:
    - `# WORKAROUND(<issue id or upstream link>): <what and until when>`;
    - `# EXTERNAL(<system>): <what the external dependency requires>`;
    - tool pragmas with a reason (`# noqa: S603 <reason>`, `# pragma: no cover` only where the coverage rule already allows it);
    - licence and shebang lines.
    - Ad-hoc tags like `TODO`, `FIXME`, `HACK` or "for now" are refused.
  - **Docstrings** are allowed only where they are published documentation:
    - the contract models and fields (they become the OpenAPI descriptions);
    - route functions (the OpenAPI operation text);
    - CLI help;
    - the public API of `packages/knots-sdk` (the authors' reference).
    - Elsewhere a docstring counts as a comment.
  - **Stop the bleeding first:** a baseline `packages/lint/baseline/comments.json` counts the existing comments per file. A file may never go above its count, and a new file starts at zero. The baseline may only shrink, and a test refuses a commit that raises it.
  - CLAUDE.md and the agent briefs say it in one line: names instead of comments, and the two exceptions.
- **Starts** after wave A7 is merged, because it touches the lint of every module.
- **Owns:** `packages/lint/` (new), `Makefile`'s `lint` target, `eslint.config.js`. CLAUDE.md is a contract diff.
- **Acceptance:**
  - VL-1 refuses a new comment and accepts each of the allowed forms (tests).
  - The baseline ratchet (tests).
  - `make check`.

#### AN-076 The prose rules of CLAUDE.md become checks

- **Build** (repository rules `VL-2` and up, in `packages/lint/`, each with the three-part message):
  - **New UI strings go through the i18n catalog:** an ESLint rule refuses a literal string in JSX text and in `aria-*`, `title`, `placeholder` and `alt`.
  - **NFR-01, no runtime call to SaaS or CDN:** an ESLint rule refuses absolute `http(s)://` URLs in `fetch`, `src` and `href` of `apps/web`. A Python rule does the same for the api and the worker, outside the connector SDK and configuration.
  - **Import boundaries:**
    - the web talks to the API only through `packages/contracts-ts`;
    - the api never imports the worker or the kernel host;
    - apps never import policy internals (the CF-012 grep becomes this rule);
    - the existing AST boundary tests move into the rule set.
  - **camelCase JSON:** every contract model uses the alias generator.
  - **Every mutating route writes one audit record and one activity entry:** a structural check over the contract routes, beside AN-066's commit sweep.
  - **Generated code:** `packages/contracts-ts/src/generated` is never edited by hand; its content equals a fresh generate. The existing test is named as the rule.
  - **Semgrep:** its three rules run in `make check`, pinned and offline, as they already do in CI.
- **Owns:** `packages/lint/`, `eslint.config.js`, `Makefile`'s `lint` and `check` targets, and the moved architecture tests (contract diffs for those outside).
- **Acceptance:**
  - Each rule has a bad and a good example.
  - The repository passes, or each finding is fixed in this issue (contract diffs).
  - `make check`.

#### AN-077 A repeated mistake becomes a rule

- **Build:**
  - `docs/lint-rules.md` gains the process:
    - when a reviewer (a person or the orchestrator) refuses the same pattern a second time, the fix is a rule, not a note;
    - the rule's catalog entry names the review it came from.
  - The orchestration briefs (`scripts/orchestration/AGENT_BRIEF.md`, `var/orchestration/briefs/rules.md`) say that `make lint`'s message is the instruction: follow the fix it names, never suppress it.
  - An inline suppression needs a reason and its own rule id, and `VL-1` counts it.
  - `make lint` prints the findings grouped by rule, each with its fix and example path, and a summary line, so the agent's loop reads one block.
- **Owns:** `docs/lint-rules.md`, `scripts/orchestration/AGENT_BRIEF.md`, `packages/lint/`'s reporter.
- **Acceptance:** reporter tests; `make check`.

#### AN-078 The comment cleanup, one issue per area

- **After AN-075.** The orchestrator splits the baseline into one cleanup issue per module (`apps/api/<module>`, `apps/worker/<module>`, `apps/web/src/<area>`, each package) and runs them four at a time.
- Each issue removes the comments of its files, by renaming and extracting functions until the code reads without them. Behaviour stays the same: no test changes except names, and `make check` passes.
- A comment that is a real workaround or an external dependency is rewritten in the allowed form.
- Each issue lowers the baseline to zero for its files.
- **The user's decision of 2026-11-25:** comments only. Docstrings stay as the place for the why (NFR and ADR references, security reasoning); AN-086 makes VL-1 stop counting them before the cleanup starts. Four cleanup issues at a time.

- **The split (2026-11-25, after AN-086 merged at 00d34a15).** The baseline holds 13,011 comment lines in 2,207 files. It is split into 16 issues, AN-078a to AN-078p, each owning exactly the files of its list (source and tests together):

| Issue | Area | Files | Lines | File list |
|---|---|---|---|---|
| AN-078a | e2e tests | 25 | 967 | `var/orchestration/an078/a.files` |
| AN-078b | e2e operators and helpers | 47 | 505 | `var/orchestration/an078/b.files` |
| AN-078c | database package | 113 | 697 | `var/orchestration/an078/c.files` |
| AN-078d | policy, audit, markdown, attachments, compliance packages | 126 | 655 | `var/orchestration/an078/d.files` |
| AN-078e | connector SDK, mock connectors, KNOTS SDK | 155 | 789 | `var/orchestration/an078/e.files` |
| AN-078f | layers, demo stories, mock world, infra, scripts | 126 | 789 | `var/orchestration/an078/f.files` |
| AN-078g | contracts (diffs only) | 36 | 262 | `var/orchestration/an078/g.files` |
| AN-078h | worker: connectors, capability data, detection, canary runs, enrichment | 127 | 935 | `var/orchestration/an078/h.files` |
| AN-078i | worker: the other modules | 249 | 1223 | `var/orchestration/an078/i.files` |
| AN-078j | API: tickets, notebooks, auth, config, activity, firewall | 150 | 949 | `var/orchestration/an078/j.files` |
| AN-078k | API: connector content and runtime, access, insider cases, flows, notebook drafts, suppressions, identity, portal, breaches, security | 173 | 798 | `var/orchestration/an078/k.files` |
| AN-078l | API: the other modules | 138 | 581 | `var/orchestration/an078/l.files` |
| AN-078m | web: ticket, shell, capabilities, config | 181 | 1056 | `var/orchestration/an078/m.files` |
| AN-078n | web: home, insider, queues, flows, portal, breaches | 173 | 1060 | `var/orchestration/an078/n.files` |
| AN-078o | web: entities, activity, admin, connectors, actions, ui, cti, roles, suppressions | 198 | 976 | `var/orchestration/an078/o.files` |
| AN-078p | web: the other modules | 190 | 769 | `var/orchestration/an078/p.files` |
| AN-078q | web: `apps/web/src/queues/TicketRow.tsx`, the one file the baseline still holds after AN-078 (added 2026-11-28) | 1 | 6 | the file itself |

- **Rules for every cleanup issue:**
  - Owns exactly the files of its list. A comment that cannot go without a change elsewhere stays, and the report names it.
  - The branch does not edit `packages/lint/baseline/comments.json`: parallel shrinks would conflict on every merge. The check passes below the count. The orchestrator runs `vs-repo-lint baseline --shrink` on main after each merge.
  - Proof of zero: run `vs-repo-lint baseline --shrink` in the worktree, show that every file of the list is gone from the baseline (or is left only with named WORKAROUND or EXTERNAL lines), then restore the file.
  - Behaviour stays the same: no test assertion, fixture value or acceptance changes; only names and structure. `make check` passes.
  - Text a comment carried that a reader needs (an NFR or ADR reference, security reasoning) moves into a docstring or doc block, not into nothing.
  - AN-078g (contracts) changes no file itself: it hands its edits as diffs, which the orchestrator applies as `[CONTRACT]` commits, and the generated files are regenerated, never edited.
  - Order: areas that an issue in flight also owns wait until that issue merges.

#### AN-082 No comments in the content bank teams write, except for a workaround or an external dependency

- **Added 2026-11-24.** This is the user's decision 2 of 2026-11-23 for content. AN-075 covers only KNOTS's own code, and none of the rules KL-1 to KL-32 checks a comment in a notebook, connector script or playbook.
- **Build:** a content rule `KL-33` [warning], in the engine of AN-070, with the three-part message. A comment is not a security finding, so it never blocks (decision 1).
  - **Where it runs:**
    - in the code cells of notebooks and in connector action scripts, through tokenize, so a `#` inside a string is never a comment;
    - in YAML comments of playbooks and detection rules, where the loader keeps them.
  - **Allowed comments:**
    - the same `# WORKAROUND(<reference>): <what and until when>` and `# EXTERNAL(<system>): <what it requires>` forms as VL-1;
    - shebang and encoding lines;
    - a suppression that names its rule and a reason.
  - **Ad-hoc tags** (`TODO`, `FIXME`, `HACK`, "for now", "temporary") are refused by name in the message.
  - **Markdown cells** of a notebook are documentation, not comments.
  - **The message names the fix:** a name for what the comment explains (an extracted function or a named variable), or the allowed form.
  - **Shipped content in the repository passes.** Each existing comment is rewritten in this issue. A real workaround or external dependency takes the allowed form.
  - The bank's own rules (AN-074) cannot make it blocking. A bank can add a stricter rule of its own as config data.
- **Owns:**
  - the new rule module in `packages/knots-sdk/src/knots/lint/` and its tests;
  - its catalog entry in `docs/lint-rules.md`;
  - the shipped notebooks, connector scripts and playbooks it rewrites (named in the design report).
- **Acceptance:**
  - every allowed form passes, and a bad and a good example for each refused form (tests);
  - `#` inside a string is not a comment (test);
  - every shipped piece of content passes;
  - `make check`.

### Wave A9 (added 2026-11-24): follow-ups of A7

#### AN-083 Queues and the command palette show the masked placeholder, from maskedFields

- **Added 2026-11-24.** From AN-079's report. The ticket and breach pages read `maskedFields`. Queues, the command palette, search results and the approval inbox still show the masked marker as text.
- **Build:**
  - The list rows of `SearchResult`, `ApprovalInboxItem`, `MyRequest` and the queue rows name their masked fields, with the same closed enums as AN-079.
  - The web shows the placeholder there through the same `isMasked` path.
  - No web module compares a value with the marker (AN-079's source scan covers the new files).
- **Owns:** decided with the design report (contract diffs).
- **Acceptance:**
  - an uncleared reader sees the placeholder in each list, and a cleared one sees the text (tests);
  - a real text equal to the marker shows as text;
  - `make check`.

#### AN-084 The role probe, vs-signals and vs-inventory log by reason code, without values

- **Added 2026-11-24.** From AN-080's report.
  - The API's role-probe startup line (`DbRolePosture`, `packages/db/src/vibesoar_db/dbrole.py`) logs only `error=OperationalError`, without a reason code.
  - `vs-signals` and `vs-inventory` do not use the shared value-free setup.
  - Uvicorn's `--reload` child process is not set up either.
- **Build:**
  - the probe line carries AN-080's reason code;
  - both CLIs log through `configure_process_logging()`;
  - the `--reload` child process is set up the same way, or the README says why it is not (it is development only).
- **Owns:** `packages/db/src/vibesoar_db/dbrole.py`, the two CLIs' entry points, and their tests.
- **Acceptance:**
  - a marker in the user, password, host and database name appears in no line of either CLI or of the probe (tests);
  - `make check`.

#### AN-085 A masked field that is not text never breaks the ticket's own schema

- **Added 2026-11-25.** From AN-083's report.
  - Since AN-079, a ticket's `cidFields` may name any `TicketMaskedField`, including enum and id fields (`priority`, `assigneeId`, `assignmentGroupId`).
  - `vibesoar_policy.masking.mask_fields` writes `"[CID masked]"` into every named field. For an enum or id field, the result is no valid `Ticket`: the web's zod schema refuses the whole ticket, and a typed client cannot read it. This is not a leak, but a reader without need to know cannot open the ticket at all.
  - AN-083's `RiskTicket` already shows the paved road: a masked priority is withheld (`null`) and named in `maskedFields`.
- **Build:**
  - Decide per field, in the design report, between two options:
    - withhold it (`null`, where the contract may allow it to be null for a masked field);
    - refuse it in `cidFields` on write (422, with an existing-row check).
  - Take the stricter option that keeps the ticket readable. A field that names a person or a team is never shown to a reader without need to know.
  - The web shows the placeholder from `maskedFields`, as for the text fields.
  - Check the queue row, the palette and the detail pages AN-083 touched.
- **Owns:** `packages/policy/src/vibesoar_policy/masking.py` and its tests, the tickets API module, the ticket web pages; contract diffs for `masked.py` and `tickets.py`.
- **Acceptance:**
  - for every `TicketMaskedField`, a ticket that names it validates against `Ticket` and against the generated zod schema, for a reader without `cid.reveal` and for one with it (parametrized test);
  - an uncleared reader never sees the value;
  - `make check`.

#### AN-086 VL-1 counts comments, not docstrings

- **Added 2026-11-25.** This is the user's decision of 2026-11-25 for AN-078.
  - Of VL-1's 59,778 baseline lines, about 42,700 are internal Python docstrings.
  - The user chose comments only: docstrings stay as the place for the why.
- **Build:**
  - VL-1 counts Python `#` comments and, in TypeScript and JS, `//` comments and block comments that are not a doc block.
  - It no longer counts:
    - a Python docstring (module, class, function, attribute);
    - a `/** … */` doc block directly before a declaration.
    A block comment that starts `/**` but documents nothing is still a comment.
  - The allowed forms, the ad-hoc tags and the "published documentation" table stay; the table is no longer needed for VL-1 and is removed or kept as reference (say which).
  - The baseline is lowered with `vs-repo-lint baseline --shrink`, never regenerated upward. No entry rises.
  - `CLAUDE.md`'s line, `AGENT_BRIEF.md`, `packages/lint/README.md` and the catalog entry say that docstrings are allowed and are where the why goes.
- **Owns:** `packages/lint/`, `docs/lint-rules.md` (VL-1's entry), the CLAUDE.md and AGENT_BRIEF.md lines (contract diffs).
- **Acceptance:**
  - a docstring and a declaration's doc block pass; a `#`, a `//` and a stray `/** */` are counted (tests);
  - the baseline only shrinks (the ratchet test);
  - `make check`.

#### AN-087 An image never ships a file its user cannot read

- **Added 2026-11-25.** On knots-test, every notebook page answered 500 with a `PermissionError` on `capabilities/detection/silver/silver-taxii-cti.ipynb`.
  - Git had run under `umask 077` on the host, so 35 tracked files in the checkout were mode 0600.
  - The images' `COPY` kept that mode, owned by root. The API and worker run as uid 10001, so they could not read the file.
  - One unreadable notebook took down the whole notebook listing, not just its own page.
- **Build:**
  - The Dockerfiles copy content with an explicit mode (`COPY --chmod`), so the host's umask never reaches an image.
  - `make homelab-build` (and the CI image build) refuses, before building, a tracked file the image copies that is not world-readable in the build context. The message names the file and the fix (`chmod go+r`).
  - The notebook and capability readers degrade per file: an unreadable file is reported as unavailable with a reason code (NFR-12: one section degrades, never the whole page), never a 500.
- **Owns:** the Dockerfiles in `infra/`, `scripts/homelab/` and its tests, the notebook and capability content readers in the API, and their tests.
- **Acceptance:**
  - a 0600 file in the build context is refused by the pre-build check (test);
  - an image built from it would still copy 0644 (test of the Dockerfile lines);
  - an unreadable notebook gives one unavailable entry and the others still list (test);
  - `make check`.

#### AN-088 The pollers' queueing lock does not flood the database log

- **Added 2026-11-25.** knots-test's Postgres logs about 1,000 `ERROR: duplicate key value violates unique constraint "procrastinate_jobs_queueing_lock_idx_v…"` an hour (`detection-poll`, `signals-poll`). Procrastinate turns the conflict into `AlreadyEnqueued`, so nothing fails. But an operator or a SIEM rule that reads the database log sees a steady error stream that hides real errors.
- **Build:** the pollers check for a queued job with that lock before they defer (or defer through a statement that does not raise), so a skipped tick writes no `ERROR` line. The behaviour is unchanged: one queued job per lock.
- **Owns:** the worker's poller scheduling and its tests.
- **Acceptance:**
  - a tick with a queued job writes no error to the database log (test against a scratch database that reads `pg_stat_database` or the server log);
  - one job per lock is still the case under two concurrent ticks (test);
  - `make check`.

#### AN-089 The API's own deferrals check the queueing lock first, like the worker's

- **Added 2026-11-25.** From AN-088's report. AN-088 made the worker's pollers and CTI triggers check for a waiting job before they defer (`vibesoar_worker.queueing`), so a tick with a waiting job writes no unique-violation line into the PostgreSQL log. The API defers through eight raw-SQL statements of its own (`_DEFER` with a savepoint and an `IntegrityError` catch), and two of them conflict in normal running:
  - `firewall/assessment.py` (`firewall-assess-changes`, `firewall-select-rules-import`), on every change edit or import while a job waits;
  - `identity/decisions.py` (`decisions-{point}`), during bursts of identity requests.
  - The other six conflict occasionally or rarely: `flows/service.py`, `notebooks/sync.py`, `kernel/queue.py`, `signals/intake.py`, `activity/attachments.py`, `connector_content/lifecycle.py`.
- **Build:**
  - One shared deferral statement that checks `queueing_lock` while `status = 'todo'` before it calls `procrastinate_defer_jobs_v1`, in a package both apps may import (the API never imports the worker, VL-5). The design report names the package; the worker's `queueing` module uses the same statement afterwards, so there is one copy.
  - All eight API deferrals use it. A lost race still hits the index and is caught as today.
  - The procrastinate pin test of AN-088 covers the shared statement.
  - The shared statement binds a priority (AN-101): action runs keep `ACTION_RUN_PRIORITY`, the six deferrals a person waits for keep `PERSON_WAITS_PRIORITY` (`vibesoar_api.kernel.queue`), the reported-mail intake stays at 0. `test_action_runs_first.py` and `test_person_waits_priority.py` keep passing unchanged.
- **Owns:** decided with the design report (the shared package, the eight API modules, `vibesoar_worker.queueing`).
- **Acceptance:**
  - for each of the eight, a deferral while a job waits defers nothing and adds no rolled-back transaction (`pg_stat_database.xact_rollback`, as in AN-088), and a lost race is refused once (tests);
  - the behaviour each caller returns to its own caller is unchanged (tests);
  - `make check`.

#### AN-091 The Bronze partition test does not fail across UTC midnight

- **Added 2026-11-26.** From AN-078c's report. `packages/db/tests/test_layers_schema.py::test_bronze_is_partitioned_by_day_seven_days_ahead` takes `utc_today()` when the test runs, but the scratch database's partitions were made when the session's migration ran. A run that crosses UTC midnight between the two expects one partition too many and fails; rerun alone it passes. The merge queue retries only timing tests, so this can stop the queue once a night.
- **Build:**
  - The test compares against the day the migration ran (the fixture records it, or the test reads it from the database: `current_date` at migration time, kept by the fixture), not the day the assertion runs.
  - Look for the same pattern in the other schema and layer tests (a clock read in the test against state the session fixture made earlier) and fix each one the same way.
  - The product rule stays: the migration makes today plus seven days. Whether something keeps the window moving afterwards is checked as it is today, unchanged.
- **Owns:** `packages/db/tests/` (after AN-078c merges) and any other test file the search finds, named in the report.
- **Acceptance:**
  - the test passes with the clock moved one day past the migration day (a test with a fixed clock or a migration day in the past);
  - `make check`.

#### AN-092 ESLint knows the browser and Node globals of the files outside the web app

- **Added 2026-11-26.** From AN-078f's report. VL-1 counts an ESLint `/* global … */` directive as a comment. AN-078f therefore rewrote three files to reach their globals another way, which reads worse than the globals did:
  - `infra/keycloak/themes/knots/login/resources/js/knots-head.js` and `knots-login.js` take `document` and `window` from `globalThis`;
  - `scripts/homelab/smoke.mjs` imports `process`, `console`, `Buffer`, `setTimeout` and `URL` from `node:` modules and takes `fetch` from `globalThis`.
- **Build:**
  - `eslint.config.js` gives the Keycloak theme scripts the browser globals and the `scripts/**/*.mjs` files the Node globals (the `globals` sets ESLint already ships, no new dependency).
  - The three files use the plain globals again.
  - No `/* global */` directive anywhere (a test over the linted files).
- **Owns:** `eslint.config.js`, the three files, and a test in `packages/lint/tests/`.
- **Acceptance:** the three files lint clean without a directive; `make homelab-test`; `make check`.

#### AN-093 The portal's own requests mask their dates like the ticket does

- **Added 2026-11-26.** From AN-085's design report. The portal's `MyRequest` takes `updatedAt` and `closedAt` from the database row (`apps/api/src/vibesoar_api/portal/service.py`, around line 764), not from the masked ticket answer. When a ticket's `cidFields` names a date, a requester without `cid.reveal` still sees it in "My requests".
- **Build:**
  - `MyRequest` reads every maskable field through the same masking as the ticket (`vibesoar_policy.masking.mask_fields`), and names what it withholds in its `maskedFields` (new `MyRequestMaskedField` members for the dates).
  - The portal page shows the placeholder from `maskedFields`, as the ticket pages do since AN-085.
  - A requester sees their own request's fields only as the masking allows: the requester is not cleared by being the requester.
- **Owns:** the portal API module and the portal web pages; contract diffs for `MyRequest` and its masked-field enum.
- **Acceptance:**
  - for each maskable field `MyRequest` carries, an uncleared requester sees null or the placeholder and a cleared one sees the value (parametrized test);
  - the answer validates against `MyRequest` and the generated zod schema;
  - `make check`.

#### AN-094 TEST pipelines read the fixture world at its own time, not the wall clock

- **Added 2026-11-26.** Main broke on 2026-11-26 without a commit: `apps/worker/tests/notebook_jobs/test_gold_pipeline.py::test_a_refused_gold_record_fails_the_pipeline` fails on main and on every branch. The Silver TEST pipeline of `silver-defender-endpoint` reads `alerts` since `datetime.now(UTC) - PIPELINE_SINCE` (30 days, `apps/worker/src/vibesoar_worker/notebooks/requests.py` line 317), and the in-process mock world's Defender alerts are dated 2026-10-27 around 07:00. Since that morning the pipeline reads no alert, Gold sees no `silver.endpoint_alerts` and the test's refused record never happens. The same wall-clock lookback is in `apps/worker/src/vibesoar_worker/connectors/scenarios.py` (around lines 465 and 842). A Gold version's TEST run on knots-test (the promotion gate's `test_run`) has the same time bomb.
- **Build:**
  - the fixture world has a reference time (the time its fixed data is written for); a TEST pipeline and a scenario read look back from that time, not from the wall clock, so the window always holds the world's data; what the mock answers at wall-clock time (an action's new event) stays inside the window too;
  - one named place for the reference time and the lookback, used by every such read;
  - a search of the repository for other wall-clock lookbacks over fixed fixture data: fix those inside Owns, name the rest.
- **Owns:** `apps/worker/src/vibesoar_worker/notebooks/requests.py`, `notebooks/gold_pipeline.py`, `silver_records/pipeline.py`, `connectors/scenarios.py` and their tests; where the reference time belongs in `packages/connectors-mock` or `apps/mockworld`, that change as a diff.
- **Acceptance:**
  - the failing test passes again;
  - the Silver and Gold TEST pipelines and a scenario run read the same records with the wall clock at today and at 2030 (an injected clock, parametrized);
  - `make check`.

#### AN-095 The editor and notebook images build without BuildKit

- **Added 2026-11-26.** The knots-test upgrade to main aed41c7f stopped at `make homelab-build`: `infra/editor/build.sh` runs plain `docker build`, and the VMs' Docker (Ubuntu `docker.io` 29.1.3, no `docker-buildx`) uses the legacy builder there, which refuses `COPY --chmod` ("the --chmod option requires BuildKit"). AN-087 added `--chmod` to every Dockerfile; the backend and web images build through `docker compose`, which brings BuildKit, so they passed. `infra/notebooks/run.sh` builds the same way. knots-prod has the same Docker. A bank's build host may lack buildx too.
- **Build:**
  - every image KNOTS builds with plain `docker build` (the editor, its egress image if built so, the notebooks image) builds on the legacy builder: no BuildKit-only syntax (`COPY --chmod`, `COPY --chown` with a variable, `RUN --mount`, heredocs, `# syntax=`);
  - AN-087's guarantee stays: every shipped file readable by the image's user, executables keep their bit, folders searchable; for single files the same way the trees already go (a build stage that normalises modes, taken with `COPY --from`), or an equivalent the legacy builder takes;
  - a static test refuses BuildKit-only syntax in the Dockerfiles built by plain `docker build`, and `readable_context.py`'s static test still passes.
- **Owns:** `infra/editor/` (Dockerfile, build.sh, egress), `infra/notebooks/` (Dockerfile, run.sh), `scripts/homelab/readable_context.py` and its tests, `docs/homelab.md` (the build host's Docker requirements).
- **Acceptance:**
  - `DOCKER_BUILDKIT=0 docker build` of the notebooks image succeeds on this PC and its files are 0644/0755 inside (`docker run --rm ... stat`); the editor image the same where its pinned inputs are at hand, otherwise its Dockerfile passes the static test;
  - the static test fails on a Dockerfile with `COPY --chmod` and passes on main's fixed ones;
  - `make check`.

#### AN-096 A tag change never tells whether a masked tag was there

- **Added 2026-11-26.** From AN-085's report. Since AN-085 a ticket whose `tags` are masked shows only its system tags to an uncleared reader. But the `tags` module's add and remove still answer differently when the tag is already there or not (a no-op against a change), so an uncleared reader with write access learns whether a hidden tag is present: an oracle (NFR-07).
- **Build:** a tag add or remove on a ticket whose `tags` are masked for the caller answers 403 `masked_field` before any comparison, the same for every tag, as AN-085 does for a masked priority, title or assignment; system tags the caller sees stay editable as today if the policy allows it, or follow the same refusal, choose the stricter and say so.
- **Owns:** the `tags` API module and its tests; the web tag editor if it needs a change (AN-085 already turns tag editing off while the tags are masked).
- **Acceptance:** a parametrized test over tags present and absent, add and remove: the same status and body for an uncleared caller, and the change applied for a cleared one; the audit record of the refusal names no tag; `make check`.

#### AN-097 The Bronze review partition test does not fail across UTC midnight

- **Added 2026-11-26.** From AN-091's report. `apps/worker/tests/signal_intake/test_bronze_review.py:126-128`, `test_the_partition_task_behind_a_reader_tries_again_next_run`, drops `bronze_events_p<wall clock + 7 days>` from a database its function fixture migrated just before. If UTC midnight falls between the migration and that line, the partition does not exist and the test fails; rerun alone it passes.
- **Build:** the test names the partition from the day the fixture migrated (as AN-091 did in `packages/db/tests/conftest.py`: the server's UTC day read just before `upgrade()`), not from the clock when the line runs. The product rule and what the test proves stay as they are.
- **Owns:** `apps/worker/tests/signal_intake/` (after AN-078i merges).
- **Acceptance:** the test passes with the clock moved one day past the migration day; `make check`.

#### AN-098 The demo reset's promotions read the bank's lint rules

- **Added 2026-11-26.** Found on knots-test (the upgrade to main 75936a42). Since AN-071 every content promotion gate reads the bank's lint rules (`vibesoar_policy.config.lint.active.promotion_rules`) and refuses `lint_config_unavailable` while no `lint` version is bound. The API's configuration runtime binds the PROD version per request; the demo scripts call the gates in their own process (`scripts/demo_capabilities.py` `gate()` → `lifecycle.promotion_gate`, `scripts/demo_connectors.py`) and bind nothing. So `make homelab-reset` refuses every Silver record, Gold, decide and enrich notebook and the CTI connectors (`taxii-cti`, `taxii-cti-publish`); the switches stay legacy, and demo-play fails on the CTI source. Besides, `demo_reset.sh` runs the step `capabilities` before the step `config`, which is where `lint` v1 reaches PROD. `make check` never runs the reset, so nothing caught it.
- **Build:**
  - The demo scripts' in-process promotions run with the `lint` version that is in PROD in the database, loaded and bound the way the API's configuration runtime does it (the same loader and `use_lint`, no copy). Never the shipped baseline in-process: ADR 0017's G16 stays (nothing falls back to the baseline); without a PROD `lint` version the gate still refuses, and the script says which step brings it.
  - The reset's steps run in an order where `lint` is in PROD before the first gated promotion (for example `config` before `capabilities`, if nothing in `config` needs `capabilities` first; say in the report what you checked).
  - Search every other script and CLI that calls a promotion gate in-process (`demo_flows.py`, `demo_config.py`, the homelab operators' helpers) and treat each the same way.
  - A test in `make check` that fails today: the demo scripts' gate path promotes a notebook and a connector version that passes lint while a PROD `lint` version exists, and refuses `lint_config_unavailable` while none exists.
- **Owns:** `scripts/demo_capabilities.py`, `scripts/demo_connectors.py`, `scripts/demo_flows.py`, `scripts/demo_reset.sh` and their tests; other files as contract diffs.
- **Acceptance:** the test above; `make check`; on the next knots-test upgrade the reset brings the Silver, Gold, decide and enrich notebooks and the two CTI connectors to PROD, and demo-play passes.

#### AN-099 The insider case file download test does not fail across a minute boundary

- **Added 2026-11-27.** From AN-092's report. `apps/api/tests/insider_cases/test_file_download.py`, `test_every_download_is_a_sensitive_read_wherever_reads_are_listed`, compares the first download's `readAt` with `frozen_now()` called again at the assertion (lines 272 and 283). `frozen_now()` in the folder's `conftest.py` is not frozen: it reads the wall clock minus one minute on every call. If a minute boundary (line 283) or UTC midnight (line 272) falls between the download and the assertion, the test fails; rerun alone it passes. Seen once in `make check` (`readAt` 22:25:57Z against 22:26).
- **Build:** the test compares against the clock the download was made at (taken once before the first download, or `caller.now`), not a second wall-clock read. Search the folder for any other test that calls `frozen_now()` twice and compares the two results, and treat each the same way. The product rule and what each test proves stay as they are.
- **Owns:** `apps/api/tests/insider_cases/` (after AN-078k merges).
- **Acceptance:** the test passes with the wall clock moved past a minute boundary and past UTC midnight between the download and the assertion; `make check`.

#### AN-100 The BD-001 refusal tests are named in the scan, not marked by a comment

- **Added 2026-11-27.** From AN-078k's report. `packages/db/tests/test_justification_schema.py` (`test_nothing_but_the_migration_history_names_the_change_work_item`) accepts a line naming `changeTicketId` outside the migration history only if the line ends with the comment `# refused name before BD-001` (`REFUSED`). VL-1 bans comments, so the two refusal tests that need the old name (`apps/api/tests/config/test_gate.py:104`, `apps/api/tests/connector_content/test_gate.py:206`) are the only places AN-078 had to keep a plain comment.
- **Build:** the scan names the refusal tests that may use the old name the way it names the migration history: a set of exact `path` and test-function pairs (or the old name built in one named constant per refusal test, read by the scan), with a docstring saying why. Every other line naming `changeTicketId`, `change_ticket_id` or `change_item` still fails the test. The two marker comments go; the refusal tests keep proving that the API refuses the old name.
- **Owns:** `packages/db/tests/test_justification_schema.py`, `apps/api/tests/config/test_gate.py`, `apps/api/tests/connector_content/test_gate.py` (after AN-078j and AN-078k merge).
- **Acceptance:** the scan still fails on a planted `changeTicketId` line in any other file, and in the two test files outside their refusal tests; no comment line left in the three files; `make check`.

#### AN-101 An analyst's action run never waits behind the worker's periodic jobs

- **Added 2026-11-27. Urgent:** blocks the knots-test proof of main cb154d29 and so the prod deploy. Found on knots-test: demo-play failed at `SEC-INC-48252` step 7 (pfrei, "Block sender"), the run button stayed disabled on "Waiting for the connector to finish the dry run…". The dry run `mail.block_sender` was deferred at 09:15:12 UTC and started at 09:16:06: 54 s in the queue. The worker runs one job at a time (`app.run_worker_async` with procrastinate's default concurrency 1), in id order, and every job has priority 0 (`apps/api/src/vibesoar_api/kernel/queue.py` inserts the row with priority 0). In those 54 s it ran about 25 periodic jobs (the decision notebooks of every capability now that the switches are gold, `canary.watch` twice, one of them 26 s, `signals.poll`, `flows.automations` and the others). The data is all there; nothing failed but the wait.
- **Why it matters to the bank:** a containment action (isolate a device, block a sender or an IP, disable an account) and its dry-run preview are what the analyst waits for during an incident (NFR-12, NFR-16). Batch work the analyst did not ask for must never stand in front of it, however much periodic work the platform takes on.
- **Build:**
  - Every job a person waits for (an action run and its dry run, from the API and from the worker's own deferrals, and any other job a request defers and a page then polls: check JIT access, on-demand enrichment, notebook and content test runs a user starts) starts within a bound that does not grow with the periodic load: the bound is the longest single job at most, or better, independent of it.
  - Choose and justify in the design report: a procrastinate `priority` for those jobs (the fetch takes the highest first), a dedicated worker loop or concurrency for the `actions` queue (a change in the worker's start, so a contract diff), or both. Say what the worst case is with each.
  - The API's deferral and the worker's deferral of the same task keep one definition of the queue, the lock and the priority (a test pins them equal, as for the queueing lock).
  - Look at why one `canary.watch` took 26 s while a story was played; report it, and fix it here only if it is in your Owns, otherwise name it.
- **Owns:** `apps/api/src/vibesoar_api/kernel/queue.py` and `apps/api/tests/kernel/`; the worker's `actions` module and its tests; other files (the worker's start) as contract diffs. AN-089 (later) also touches the API's deferrals; this issue goes first.
- **Acceptance:**
  - a test on a real database: with a backlog of periodic jobs queued before it, an action run deferred by the API is the next job the worker takes (or runs in its own loop at once), for the API's and the worker's deferral;
  - the dry run's wait in the demo's flow, measured with the periodic load of a homelab stack (canaries on, the switches gold), stays under 5 s; say how you measured it;
  - `make check`; on the next knots-test upgrade demo-play passes `SEC-INC-48252` step 7.

#### AN-102 The commit-before-answer sweep does not depend on the seeded review date

- **Added 2026-11-27. Urgent, built by the orchestrator:** it stopped the merge queue. `apps/api/tests/kernel/test_commit_before_answer.py::test_every_changing_route_commits_before_it_answers` comments on the seeded insider case `SEC-ITP-48203`, whose review date is fixed by the seed (opened 2026-10-28 10:00 UTC, `REVIEW_DAYS` 30: 2026-11-27 10:00 UTC). Since then `addInsiderCaseComment` answers 409 `review_overdue` and the sweep fails on every branch.
- **Build:** the sweep's fixture puts that case's review 30 days ahead of the wall clock on its scratch database, so the route answers 2xx as the sweep needs; the overdue rule itself stays as `insider_cases/test_workflow.py` proves it.
- **Owns:** `apps/api/tests/kernel/test_commit_before_answer.py`.
- **Acceptance:** the test passes after the seeded review date; `make check`.

#### AN-103 The demo's insider cases stay workable on any day of a demo

- **Added 2026-11-27.** From AN-102. The demo seed fixes every time (`DEMO_DAY` 2026-10-30, KN-030) so two runs write the same rows, and a demo some days later shows more clocks overdue, by design. But an insider case past its review date refuses comments and other work (`review_overdue`), so the demo's stories that work the seeded cases break as the real clock passes their review: `SEC-ITP-48203` (Legal's request) since 2026-11-27 10:00 UTC, `SEC-ITP-48201` (whistleblowing, used by `e2e/tests/23-insider.spec.ts` step 8 and AN-044's start) from 2026-11-28 11:00 UTC. `SEC-ITP-48153` (HR, opened 2026-09-01) and the DLP case are overdue already, which may be meant to show the overdue state.
- **Build:**
  - Decide per seeded case whether the story needs it workable or overdue, and say so in the seed's docstring.
  - A case a story works stays workable on any day of a demo for at least a year after `DEMO_DAY`, through the product's own path, not a hidden write: for example the seed records an approved review extension (four-eyes, the requester and the approver named, ADR 0029) long enough, or the reset's play extends the review as an operator would before it works the case. Keep the seed deterministic (two runs write the same rows), or say why it cannot be and what replaces that guarantee.
  - A case meant to show the overdue state stays overdue.
  - Search the e2e suite, demo-play's plan and the homelab operators for every story step on a seeded insider case and check each against the review date.
- **Owns:** `packages/db/src/vibesoar_db/seed/demo/insider.py` and its tests; the demo-play plan and the e2e insider spec if a step needs the extension; other files as contract diffs.
- **Acceptance:** a test that seeds the demo, moves the clock to `DEMO_DAY` + 365 days and works (comments on) every case a story works, while the overdue cases still answer `review_overdue`; `make check`; the next slot-2 e2e run passes `23-insider.spec.ts`.
- **Decided 2026-11-27 (orchestrator, from the design report):** ADR 0029 IR6 caps a case at 365 days from opening (`review.maxCaseDays`), so no product path keeps a seeded case workable a full year after `DEMO_DAY`. A seeded chain of back-to-back extensions was refused (it reads as rubber-stamped approvals). Instead the seed keeps its fixed dates; the reset's play extends `SEC-ITP-48201` and `SEC-ITP-48203` live through the product's four-eyes extension, only as far as needed (pfrei requests, mkessler approves), and reports the item blocked at the cap instead of faking a date. `SEC-ITP-48199` stays overdue and `SEC-ITP-48153` closed on purpose. Owns grow by the demo-play plan and the operators' helpers in `e2e/operators/`. AN-102's fixture line stays. Acceptance: a test of the play's extension step (none when workable, the minimum four-eyes extensions when overdue, blocked at the cap); a seeded test of the intended overdue and closed states; `make check`; the next knots-test demo-play passes with the extension notes on 48203.

#### AN-104 One canary watch never holds the worker's main loop for half a minute

- **Added 2026-11-27.** From AN-101's report. On knots-test the first `canary.watch` after its `*/15` schedule took 26 s (09:15:09). `CanaryService.schedule` starts one run per subject, now including every Gold notebook version in PROD since the switches went to gold, and `CanaryRunner.advance_all` (`canary/runner.py`) advances every running canary one after another inside that single job; each Silver/Gold record canary's `_prepare` starts a fresh `KernelProcess` (process start plus a tick). AN-101 took the action runs out of the main loop, but every other job of the main loop, the detection pollers among them, still waits behind such a watch, and the watch grows with each capability promoted to gold.
- **Build:**
  - Measure first: per-canary time of a watch on the demo's PROD set (kernel start, tick, compare), logged by reason code only. The design report names the share of kernel starts.
  - Then bound the watch: for example advance record canaries concurrently with a small cap, or give each record canary its own job (one queueing lock per canary). A canary's verdict, its evidence and its audit record stay exactly as today; a canary never skips a check to be faster.
- **Owns:** the worker's `canary` module and its tests; other files as contract diffs.
- **Acceptance:** a test with the demo's PROD canary set and kernel starts of the measured length shows no single main-loop job longer than 5 s from canaries (or the design report says why a different bound and what it is); a canary's verdicts and audit records are byte-for-byte the same as before for the existing canary scenarios; `make check`.

#### AN-105 A masked date is not given away by the times around it

- **Added 2026-11-28.** From AN-093's report. Since AN-093 a ticket's `updatedAt` and `closedAt` named in its `cidFields` are `null` for an uncleared reader on the ticket and in My requests. The times around them still carry the same instant: an approval step's `decidedAt`, the activity entries' `createdAt` the reader may see, and the SLA chip's elapsed time. An uncleared reader can read the masked date back from them (NFR-07).
- **Build:**
  - Design report first: every field an uncleared reader gets that equals or bounds a masked date (ticket, My requests, approvals inbox, activity feed, SLA, notifications, exports), each with what it gives away.
  - Then each one follows the date: withheld (`null`, named in `maskedFields`) where the date is masked, the same rule and helper as AN-085 and AN-093, no copy. A field the reader needs to do their job (an approver's own decision time) stays, and the report says why.
- **Owns:** decided with the design report; contract changes as diffs.
- **Acceptance:** a parametrized test over each listed field, cleared and uncleared: the uncleared reader gets no value from which the masked date follows to the minute; the cleared reader sees everything as today; no masked value in logs or audit details; `make check`.

#### AN-106 Every masked-field refusal leaves an audit record, and the route summaries name it

- **Added 2026-11-28.** From AN-096's report. AN-096's refusal of a tag change on masked tags writes one audit-only `denied` record (operation, status, code, reason, fields; never the value), so an auditor sees an uncleared caller probing a masked ticket. AN-085's refusals of a masked priority, title or assignment (`tickets.mutations.refuse_masked`) write none. Besides, the `addTicketTag` and `removeTicketTag` summaries in `vibesoar_contracts/routes.py` still name only `403 system_tag`, not `403 masked_field`.
- **Build:**
  - Every caller of `refuse_masked` leaves one audit-only `denied` record like AN-096's (the same helper, moved where both modules use it, no copy), naming the operation and the masked field names, never a value; no activity entry, nothing logged with a value.
  - The route summaries of every route that can answer `masked_field` name it (contract diff, regenerated `openapi.json`).
- **Owns:** `apps/api/src/vibesoar_api/tickets/mutations.py` and the modules calling `refuse_masked`, their tests; contracts as diffs.
- **Acceptance:** a parametrized test over every `refuse_masked` path: one `denied` audit record, no value in it, the hash chain verifies, the answer unchanged; `make check`.

#### AN-107 The type-specific times and an approval's note follow a masked ticket

- **Added 2026-11-28.** From AN-105's design report. AN-105 withholds the ticket-wide neighbours of a masked `updatedAt` or `closedAt`. Some places outside its scope still carry the same instant or masked text:
  - the firewall change's `push.pushedAt` and `verification.verifiedAt`, an exception's `approvedAt`, lineage `decidedAt`, provenance `approvals.decidedAt`;
  - the breach register's `closedAt`, a direct copy of the ticket's (`breaches/register.py`);
  - `Approval.note` on a `cid` ticket is never masked: free text that can repeat the title or the description.
- **Build:** design report first, listing each field, its route and what it gives away. Then each one follows the ticket's masking with AN-105's helpers (`masks_dates`, `mask_fields`), no copy. A note is masked wherever the ticket's title or description is masked, as AN-093 does for the outcome. A field a reader needs for their own act (their own approval note) stays, and the report says why.
- **Owns:** decided with the design report (the firewall, exceptions, lineage, provenance and breaches modules, the approvals module for the note); contracts as diffs.
- **Acceptance:** a parametrized test over each listed field, cleared and uncleared: the uncleared reader gets no value from which the masked date or text follows; the cleared reader sees everything as today; no masked value in logs or audit details; `make check`.

#### AN-108 The ESLint baseline test brings its own baseline

- **Added 2026-11-28.** A hotfix by the orchestrator. Commit b77bec65 shrank the VL-1 comment baseline to one file, `TicketRow.tsx`. `packages/lint/tests/test_eslint.py` took the first baselined `.ts` file when it loaded, found none, and failed to load with `StopIteration`, so main's `make check` failed and the merge queue stopped on AN-105. AN-078q empties the baseline, which would break the test for good.
- **Build:** the VL-1 ESLint rule takes an optional `baselineFiles` option in place of the committed baseline. The probe passes a fixed baseline (`apps/web/src/vl1-probe/baselined.ts`, 3 lines) for the within-baseline and one-more-line cases only. Every other case runs against the real baseline.
- **Owns:** `packages/lint/eslint/no-comments.js`, `packages/lint/tests/eslint_probe.mjs`, `packages/lint/tests/lint_repository.py`, `packages/lint/tests/test_eslint.py`, `packages/lint/README.md`.
- **Acceptance:** the assertions of `test_a_file_within_its_baseline_passes_and_one_more_line_fails` are unchanged. The lint tests pass with the current baseline and with an empty one. `make check`.

#### AN-109 A firewall change's record entity follows the change's masking

- **Added 2026-11-28.** From AN-107's report. `getEntity` on the change record (`<rule>~<ticket>`, read by `ChangeAssessmentPanel`) serves its stored attributes unmasked to every reader cleared for its classification: `reasonMd`, `push.pushedAt`, `verification.verifiedAt` and the assessment. That includes cid-cleared readers without `cid.reveal`. AN-107 withholds exactly these on `FirewallChange`. AN-083's README already lists `reasonMd` as "still left out".
- **Build:** design report first. The entity answer masks the same fields as the change, through AN-107's helpers (no copy), named in `maskedFields`, and the web shows the placeholder from the list.
- **Owns:** decided with the design report (the entities module and its web panel); contracts as diffs.
- **Acceptance:** a parametrized test over each attribute, cleared and uncleared. The uncleared reader gets no masked value. The cleared reader is byte for byte unchanged. `make check`.

#### AN-110 A deadline dispensation's decision time follows a masked breach

- **Added 2026-11-28.** From AN-107's report. The compliance obligation and overview routes still show a dispensation's `decidedAt`, which equals the breach's sign-off time that AN-107 withholds. `DeadlineDispensation.decidedAt` is nullable since AN-107, but `ComputedDeadline` and `DeadlineOverviewItem` still require it.
- **Build:** the compliance routes withhold it where the breach's sign-off time is withheld, named in `maskedFields`, through AN-107's `breaches/times.py` (no copy).
- **Owns:** the compliance API module and its web view; contracts as diffs.
- **Acceptance:** cleared and uncleared tests on both routes. `make check`.

#### AN-111 The demo seed moves `updatedAt` the way the product does

- **Added 2026-11-28.** From AN-107's report. The seed sets a breach's `updatedAt` to its last event (`seed/demo/model.py:459`), so SEC-PDB-48210's `updatedAt` equals its notice's decision time, though the product never moves the ticket on a notice decision. AN-107 withheld the notice time as the stricter choice. A seed that disagrees with the product weakens every "this time never equals `updatedAt`" proof.
- **Build:** the seed's `updatedAt` follows the same events as the product's writes. A test replays the product's rules over the seeded scenario.
- **Owns:** `packages/db/src/vibesoar_db/seed/demo/` and its tests.
- **Acceptance:** for every seeded ticket, `updatedAt` equals the latest event that moves it in the product. The demo stories still pass. `make check`.

#### AN-112 Identity membership review and removal times follow the ticket they come from

- **Added 2026-11-28.** From AN-107's report. `Membership.review.decidedAt` and the `temporaryRemoval` times are shown whether or not the reader can read the ACC-REV or incident ticket they come from. They are lower bounds, and AN-107 did not check whether they can equal a masked date.
- **Also (from AN-109's report):** membership provenance in `identity/views.py:92` builds `Provenance` without AN-109's generic reason rule, so the reason from a `cid` ACC-REQ is still shown. Apply AN-109's rule (`entities/masking`), no copy.
- **Build:** design report first. It says whether each time can equal a masked date of its ticket. Withhold where it can, through AN-105's and AN-107's helpers; where it can't, say why in the README and prove it with a test.
- **Owns:** the identity module (views) and its tests; contracts as diffs.
- **Acceptance:** cleared and uncleared tests. `make check`.

#### AN-113 The firewall's own rule answers withhold a masked next review

- **Added 2026-11-29.** From AN-109's report. AN-109 withholds a rule's provenance `nextReviewAt` where an applied recertification set it and that recertification's dates are masked for the caller. The firewall's own answers still show it: `listFirewallRules`, `getFirewallRule` (`firewall/routes.py:96`) and the change preview's touched rules (`preview.py:120`). `RuleProvenance` has no `maskedFields`. AN-109's batch helper `record_masking.masked_next_reviews` is ready for these. Also, `apps/api/src/vibesoar_api/tickets/README.md:119` still lists the firewall change's `reasonMd` as "still left out", which AN-107 and AN-109 have fixed.
- **Build:** `RuleProvenance.maskedFields` (`nextReviewAt`), set through `masked_next_reviews` in one batch per answer, with the web placeholder from the list. Also fix the README line.
- **Owns:** `firewall/routes.py`, `firewall/preview.py`, the firewall web views, the tickets README line; contracts as diffs.
- **Acceptance:** cleared and uncleared tests on the three answers, and the same statement count for 1 and 5 rules. `make check`.

#### AN-114 Opening an insider case leaves `updatedAt` empty, like every other creation

- **Added 2026-11-29.** From AN-111's report. `insider_cases/service.py` `open_case` inserts the ticket (553), flushes (569), then sets `description_md` (586). That second write is an UPDATE, so the trigger `tickets_track_changes` (migration 0011) sets `updated_at` to the database's transaction-start `now()`, not the API's clock, and only when the description is non-empty. Every other creator leaves `updatedAt` null.
- **Build:** compute the pseudonymised description before the insert and insert it with the row, so an opened case keeps `updatedAt` null. Update the seed's `INSIDER_CASE_OPENED_WITH_DESCRIPTION` rule and AN-111's probe, which will catch the change.
- **Owns:** `apps/api/src/vibesoar_api/insider_cases/` and its tests; the seed's rule and probe as a contract diff.
- **Acceptance:** an opened case has `updatedAt` null with and without a description; AN-111's probe passes with the updated rule; the pseudonymisation and its audit are unchanged. `make check`.

#### AN-115 A recertification's `review_due` finding withholds a masked next review

- **Added 2026-11-29.** From AN-113's report. The recertification selection's `review_due` finding carries the next review's date in `FirewallRule.recertification.assessment.findings[].fields.nextReviewAt`, set at `apps/worker/src/vibesoar_worker/firewall/decision_spec.py:170` and served by `firewall/routes.py` `_selection`. Once a masked recertification's next review falls due, it gives away the applying day that AN-109 and AN-113 withhold. `Decision` has no `maskedFields`.
- **Build:** design report first: how a finding's field is withheld (a `maskedFields` on the finding or the decision, the marker or null), through AN-109's `record_masking.masked_next_reviews` in one batch, no copy; the web placeholder.
- **Owns:** `firewall/routes.py` (`_selection`), the firewall web view of the selection, and their tests; contracts as diffs.
- **Acceptance:** cleared and uncleared tests; a cleared reader's answer unchanged apart from an empty `maskedFields`; the same statement count for 1 and 5 rules. `make check`.

#### AN-116 Showing a `cid` request's reason in a provenance answer writes a read audit

- **Added 2026-11-29.** From AN-113's report. NFR-06 audits every read of sensitive data. The rule answers (`listFirewallRules`, `getFirewallRule`, the change preview) and `getEntityProvenance` show a cleared reader the reason of a `cid` request ticket without a read audit record.
- **Build:** design report first: which answers show a `cid` reason unmasked, how one audit record per answer (not per ticket) names the tickets read, so the statement count stays fixed, and how it matches the existing read audits of `cid` ticket fields.
- **Also (from AN-112's report):** the identity read routes that show a membership's provenance `reason` or `temporaryRemoval.reason` from a `cid` ticket to a cleared reader write no read audit either; the same rule applies there. So do the entity graph's membership answers (`getEntity`, the neighbourhood, AN-118) where they show a `cid` removal reason unmasked.
- **Owns:** `firewall/routes.py`, `firewall/preview.py`, `entities/` provenance and membership routes, `identity/` read routes and their tests; the audit writer as a contract diff if needed.
- **Acceptance:** a cleared reader's read of a `cid` reason writes exactly one audit record per answer naming the tickets (firewall, entity provenance and identity answers); an uncleared reader (masked) writes none; the statement count stays fixed for 1 and 5 rules. `make check`.

#### AN-117 The homelab init gives the connector CA folder its mode whatever the umask

- **Added 2026-11-29.** From OS-008's export run. `scripts/homelab/init.py:724` creates `infra/homelab/connector-ca/` with `mkdir(mode=0o755)`, which the caller's umask narrows: under `umask 077` the folder is 0700, the API and worker containers cannot read the mounted CA, and `test_the_connector_defaults_change_nothing` fails. A bank operator's hardened shell often runs with `umask 077`.
- **Build:** set the folder's mode explicitly after creating it (and on an existing folder that is narrower), as the script already does for its private files. Check the other folders and files init.py and the homelab scripts create for the same reliance on the umask (public ones get their mode set; private ones stay 0700 or 0600 whatever the umask).
- **Owns:** `scripts/homelab/init.py` and `scripts/homelab/tests/`.
- **Acceptance:** `make homelab-test` passes under `umask 077` and under `umask 022`, with a test that runs init under `umask 077` and checks the CA folder is 0755 and the private files 0600. No private mode is widened. `make check`.

#### AN-118 The entity graph withholds a membership's masked times and texts

- **Added 2026-11-29.** From AN-112's report. AN-112 masks a membership in the identity answers, but the entity graph serves the same membership entity (`group:<g>:member:<u>`) from its stored attributes unmasked: `getEntity` and the neighbourhood return `temporaryRemoval.reason`, `temporaryRemoval.restoredAt`, `review.decidedAt` and `updatedAt`, and the web entity panel renders them. `getEntityProvenance` on a membership does not withhold its `nextReviewAt`, because AN-109's rule covers only firewall recertifications. A reader without need to know learns through the graph what the identity answer withholds (NFR-07).
- **Build:** design report first: which stored membership attributes follow which ticket (the same rules as AN-112's `identity/views.py`, reused, not copied), how the graph answers name what they withhold (`maskedFields` on the entity or its attributes), the fail-closed rule for a ticket that does not load, and that 1 and 5 entities run the same statements.
- **Owns:** `apps/api/src/vibesoar_api/entities/`, the web entity panel and their tests; the contracts as a contract diff.
- **Acceptance:** for each attribute above, an uncleared reader gets it withheld or marked through `getEntity`, the neighbourhood and `getEntityProvenance`; a cleared reader's bytes are unchanged apart from an empty `maskedFields`; the statement count stays fixed. `make check`.

#### AN-119 A person's earlier leaver ticket stays linked after a newer one

- **Added 2026-11-29.** From AN-112's report. A removed membership links to the leaver ticket through the user record, which holds only the newest leaver. Once a newer leaver replaces it, an older removal no longer finds the ticket that removed it: its provenance and AN-112's masking rule lose that ticket (the masking then fails closed, but the link is lost).
- **Build:** design report first: store the removing ticket on the membership (or an equivalent link) when a leaver removes it, with a migration that backfills from the activity or audit trail where possible.
- **Owns:** the identity module, its DB model and migration, and their tests.
- **Acceptance:** after two leavers for one person, each removed membership names the leaver that removed it; AN-112's masking follows that ticket. `make check`.

#### AN-120 The air-gapped bundle's checksum step covers every file

- **Added 2026-11-29.** From OS-010's report. `docs/runbook.md`'s bundle step runs `sha256sum ../bundle/*`, which fails on the bundle's directories (the standalone pnpm's `dist/`, among others), so the checksum list that the air-gapped side verifies is incomplete or the step stops. A bank moves the bundle across an air gap and must verify every file (NFR-10).
- **Build:** a checksum list over every file in the bundle, recursively, with relative paths and a stable order, and the matching verify command on the air-gapped side; a test that builds a small bundle tree with a nested folder and checks both commands.
- **Owns:** `docs/runbook.md` (the bundle section) and a test beside the other runbook or release tests.
- **Acceptance:** the documented commands verify a nested bundle and refuse one changed file. `make check`.

#### AN-121 Tests that fail under load pass under load

- **Added 2026-11-30.** From OS-009's merge and AN-110's report. Under a load average around 20 (four agents and the merge queue), these failed and passed alone: `apps/mockworld/tests/world/test_digest.py::test_a_fault_fails_the_next_answer_of_one_product_then_it_answers[unavailable-…]` (the fault injection itself timed out against the mock world, `hang_seconds=2.0`), and the web Vitest files for `topology` (polling), `a11y` (dark-theme combobox), `search` (Escape), `portal/access` and `cti/sightings`. A merge-queue stop on a timing flake costs an hour.
- **Also (the owner, 2026-11-30: "we seem to have a lot of these flaky tests"):** the same test failed again in the public export's full check (its `timeout` variant), so it is not a one-off. First survey every test the merge queue or an agent saw fail and then pass on a rerun: `var/orchestration/mq-an.out`, `var/orchestration/merge-*.log`, `var/orchestration/worktree-check-*.log` and the tests `merge.sh` reruns alone. List them by file with the count and the cause (wall clock, ordering, a shared resource, load). Fix the mock-world digest test first, then the rest in order of how often they failed.
- **Build:** for each, find what waits on wall-clock time and make it wait on the event instead (fake timers, a condition, an explicit deadline far from the default), without loosening what the test asserts. Where a real timeout is the point, give the setup step its own generous deadline separate from the one under test.
- **Owns:** the named test files and their helpers, and the tests the survey finds; a fix in product code (for example a timeout that should be configurable) is a contract diff.
- **Acceptance:** the survey is in the report; each fixed file passes 20 runs in a row under a synthetic load (for example `stress-ng --cpu 32` or a parallel `make check`), and every assertion is unchanged. `make check`.

#### AN-122 The breach store's notice states run one query, not one per breach

- **Added 2026-11-30.** From AN-110's report. `BreachStore.notice_states` runs one query per breach, so the compliance overview's statement count grows with the number of breaches.
- **Build:** one query for all breaches of an answer, with the same result.
- **Owns:** `apps/api/src/vibesoar_api/breaches/store.py` and its tests.
- **Acceptance:** 1 and 5 breaches run the same statements; results unchanged. `make check`.

#### AN-123 Migrating never deadlocks against a running KNOTS process

- **Added 2026-11-30.** From the owner's first run of the public repository on a second machine: `make dev` failed in `vs-db migrate` at migration 0040 (`DROP POLICY outbox_append ON outbox`) with `DeadlockDetected`. Another session held a lock on `outbox` while the migration's transaction held one that session wanted, most likely a KNOTS container or process from an earlier run still connected to the same database (`make db-up` starts only postgres and keycloak and leaves the project's other containers running). The message gives the operator no hint, and a bank's upgrade runbook needs a migration that either runs or refuses cleanly.
- **Build:** design report first.
  - Every KNOTS process names its database sessions (`application_name`: `knots-api`, `knots-worker`, `knots-audit-writer`, …), never with a credential or a user name in it.
  - `vs-db migrate` checks for other sessions on its database before it starts. If any are there, it refuses with exit 1, naming them by application name, client address and start time (never a query text), and says how to stop them (`make docker-down`, or the other `make dev`). `--wait <seconds>` waits for them to go instead, and `--force` migrates anyway.
  - **Two migrations never race.** The owner then found the cause: the full container stack (`make docker-up`, whose `migrate` container migrates on start) and the host's `vs-db migrate` ran against the same fresh database at the same time. `vs-db migrate` and the `migrate` container take one PostgreSQL advisory lock for the whole run: the second waits (with a message) or, with `--no-wait`, refuses.
  - The migration runs with a `lock_timeout`, so a late session makes it fail fast with a clear message instead of a deadlock halfway through. Each migration stays in its own transaction, so a rerun continues where it stopped.
  - `make dev` and `make docker-up` stop the project's stale KNOTS containers, or say they are running, before migrating.
  - The runbook's upgrade section describes it.
- **Owns:** `packages/db/src/vibesoar_db/migrate.py`, `cli.py` and its tests, the session naming in each process's database setup (as contract diffs where outside `packages/db`), the `Makefile` `dev` and `docker-up` targets as a contract diff, `docs/runbook.md` (upgrade).
- **Acceptance:** two migrations started at once on a fresh database end with one migrated database and no deadlock; with a second session open on the database, `vs-db migrate` refuses and names it, `--wait` succeeds once it closes, and a session that arrives mid-migration makes it fail within the lock timeout, not deadlock (tests on a scratch database); every process's sessions carry their name. `make check`.

#### AN-124 make demo-login prints every demo user with password, roles and the current code

- **Added 2026-11-30.** The owner: "the totp logins are very annoying, can we maybe add a make demo-login that prints all the users, roles, passwords and totp codes?" Built by the orchestrator.
- **Build:** `make demo-login` (`WATCH=1`, `ONLY=`) reads only the tracked realm export and prints the published `local-dev-only-` passwords and the current TOTP code of every demo user, with their roles, default role, groups and clearance. Any other value shows "not a published demo value", so a realm with its own secrets prints none. No call to Keycloak, no `.env`.
- **Owns:** `scripts/demo_login/`, the `Makefile` target and mypy line, the `pyproject.toml` test path, a line in `infra/keycloak/README.md`.
- **Acceptance:** every user's code equals an RFC 6238 oracle checked against the RFC 4226 vector; an own value is never printed; `make check`.

#### AN-125 make demo-showcase plays in a visible browser and says what it does

- **Added 2026-11-30.** The owner: "make demo-showcase would be cool if it would open the browser and actually show what it's doing". After AN-126 (the stack detection, so the showcase also works on `make dev` without `E2E_WEB_URL`). Today the operators (`e2e/operators/playwright.config.ts`) run headless, so the showcase (chapter D: a flow change through TEST, the shadow run and promotion to PROD) is a log in a terminal.
- **Build:** design report first.
  - **Visible by default where there is a screen:** headed when `DISPLAY` or `WAYLAND_DISPLAY` is set, headless otherwise (CI, ssh, the proof runs). `HEADED=1` and `HEADED=0` override. The same switch for `make demo-play` and `make demo-showcase STEP=…`.
  - **A pace a person can follow:** a `SLOWMO` in milliseconds (default about 400 when headed, 0 headless) and short pauses on the pages that matter, without changing what the operator does or checks.
  - **Narration in the page:** a caption bar that says the current step in plain English ("admin1 commits a change that drops the IP evidence", "TEST fails: the scenario catches it", "waiting for the shadow run: 2 of 3 PROD batches", …) and a drawn cursor. Reuse OS-013's caption and cursor helper from `e2e/operators/video/`, no copy. The page CSP is not bypassed.
  - **The long waits are visible:** during the shadow wait (up to about 35 minutes), the browser shows the notebook's shadow page with the caption counting batches, and the terminal prints the same.
  - **The sign-in session survives the wait:** the FT-090 proof lost admin1's session to the idle timeout during a 35-minute shadow wait. Keep the session alive the way a person would (a page refresh before the idle limit), never by changing the session rules.
  - The README and `e2e/operators/README.md` say how to watch it.
  - **The admin role is switched on, or the run stops and says why** (the owner, 2026-11-30: "the showcase doesn't activate the admin role"). `ensureWorkRole` (`e2e/src/roles.ts`) skips the activation silently when the active rbac version does not configure `platform_admin` (for example after `make dev` without `make demo-reset`) or when an active role conflicts with it (for example a session cached in `var/operators/state/`), and the showcase then fails later with an unclear error. The showcase checks admin1's and admin2's active roles before its first step. When a role cannot be switched on, it stops with one line naming the person, the role and the reason, plus the fix (`make demo-reset CONFIRM=yes`, or removing the cached session). The same check runs for every operator that needs a work role. On the owner's clean fresh-laptop run (after `make demo-reset CONFIRM=yes`, 2026-11-30) admin1's role was switched on and the showcase reached the shadow-run step; the earlier failure came from a mixed-up local state. Keep the check and its clear message for the cases above.
- **Owns:** `e2e/operators/` (the config, `showcase.op.ts`, `stage.op.ts`, `play.op.ts`, a narration helper) and its tests, `e2e/src/roles.ts` and its tests; the `Makefile` variables as a contract diff.
- **Acceptance:** with a display, `make demo-showcase` opens a browser and plays chapter D with captions to the same result and report as today; without one it runs headless as today; `HEADED=0` keeps CI unchanged; a Vitest test covers the headed/headless choice and the caption texts; one run on slot 2 passes headed under Xvfb or a real display. `make check`.

#### AN-126 make demo-login rkeller opens a browser signed in as that user

- **Added 2026-11-30.** The owner: "in the make demo-login an option to start a browser and login as that user would be nice like make demo-login rkeller". After AN-124.
- **Build:** design report first.
  - `make demo-login rkeller` (the extra word is taken as the user, not as a make target; `make demo-login AS=rkeller` works too) opens a visible browser window, signs in through Keycloak with the user's published password and current TOTP code, switches on their work role with the step-up where they have one (`e2e/src/roles.ts`, `ensureWorkRole`), and leaves the window open on the home page until the person closes it. `make demo-login` with no user still prints the table (AN-124).
  - Reuse the operators' sign-in (`e2e/operators/session.ts`, `signIn`, `answerKeycloak`); no second copy of the Keycloak steps. A fresh browser profile each time, so two users can be open side by side (for example `rkeller` and `msteiner` for a four-eyes step).
  - **The right stack:** today the operators default to the container stack's web on :4173 (`e2e/src/env.ts`), while `make dev` serves the web on :5173, so the operators fail against `make dev` unless `E2E_WEB_URL` is set. Detect which local stack answers (the `make dev` web on :5173, else the `make docker-up` web on :4173, the API on :8000), with `E2E_*` still overriding, and say which one is used. AN-125's showcase uses the same detection.
  - **Local only:** it refuses any URL that is not `127.0.0.1` or `localhost`, and a user without a published demo value (AN-124's rule), so it never automates a sign-in on a homelab or a real realm.
  - Without a display, it says so and prints the table row instead.
- **Owns:** `e2e/operators/login.op.ts` (new) and its test, `e2e/src/env.ts` (the stack detection) and its test, `scripts/demo_login/`; the `Makefile` target as a contract diff.
- **Acceptance:** `make demo-login rkeller` opens a signed-in window on `make dev` and on `make docker-up` without setting a variable; `msteiner` gets the approver role switched on; a non-local URL and an unknown user are refused; a Vitest test covers the detection and the refusals; `make check`.

#### AN-128 A docs-only branch merges with a docs check, not the full make check

- **Added 2026-11-30.** The owner: "for the merges that don't touch app code you will not run make check right?" Today `scripts/orchestration/merge.sh` runs the full `make check` (45 to 60 minutes under load) for every branch, also for one that changes only Markdown (OS-009's history scrub, OS-010's docs). But Markdown is read by tests (the brand test, `test_history`, the threat-model tests, the vibe-coding guide test), formatted by ruff (code blocks) and scanned by the repo rules (VL-11 and the link rules), so skipping every check is not safe.
- **Build:** design report first.
  - **When:** every changed path is documentation: `*.md` files, plus images or media under `docs/`, and nothing else (no code, config, lockfile, notebook, YAML, JSON or Makefile). The rule is data in one place, with a test.
  - **What runs instead:** `make lint` (ruff with the Markdown code blocks, ESLint, Prettier, every `vs-repo-lint` rule including VL-11 with the site files when present), every test file that names a changed path or its file name, `test_history.py` and the orchestration tests. Then the same on `main` after the merge, as today.
  - **Visible:** the queue log says "docs check" or "full check" for each branch, with the rule that chose it. `FULL=1` on a queue line forces the full check.
  - The direct Markdown commits on main (the wave files) get a command for the same docs check, which replaces the orchestrator's hand-picked test runs.
  - `docs/vibe-coding.md` and `scripts/orchestration/README.md` describe it.
- **Owns:** `scripts/orchestration/` (`merge.sh`, `mergeseq.sh`, a selector script and their tests), `docs/vibe-coding.md` (the merge-queue section).
- **Acceptance:** a docs-only branch passes the queue with the docs check in minutes; a branch with one code file gets the full check; a docs change that breaks a test that reads it (for example the brand test) is refused by the docs check; `test_merge_queue` passes; `make check`. After AN-121, whose contract diff also changes `merge.sh` (per-attempt logs).

#### AN-129 The showcase waits for the shadow run's status line

- **Added 2026-11-30.** From the owner's fresh-laptop verification of `461cb7f`: `make demo-showcase` did 7 steps, then failed in strict mode at `e2e/operators/showcase.op.ts:321`. Right after "Start a shadow run against PROD", the version card briefly shows two `role=status` lines (a "Loading…" placeholder and the shadow-run message). Built by the orchestrator: the operator waits for the status line that holds the message. Merged through the queue; the next showcase run proves it.

#### AN-130 make check passes on its first run against a new PostgreSQL server

- **Added 2026-11-30.** From the owner's fresh-laptop verification of `461cb7f`, `VIBESOAR_REQUIRE_DB=1 make check` on a brand-new PostgreSQL volume: 458 errors in 42 files, all `UniqueViolation … pg_authid_rolname_index … (rolname)=(app_rw)` from migration `0002_roles_audit_rls.py`'s `DO $$ … IF NOT EXISTS (SELECT FROM pg_roles …) THEN CREATE ROLE app_rw …`. Roles are cluster-wide, so the 8 xdist workers migrating their scratch databases at the same moment race on the first creation. Every file passes alone, and a second run on the same server passes because the roles exist. Every newcomer's first `make check` fails this way. Also 3 failures in the same run, probably from that load: `capability_data/test_volume.py` (two watermark and window tests) and `config_runtime/test_shadow.py::test_a_full_window_is_completed_and_the_next_one_opens` (2 evaluations, 1 expected); AN-121 takes them.
- **Build:** design report first. Create the cluster-wide roles once and safely before parallel migrations: take a PostgreSQL advisory lock around role creation (in the test harness's scratch-database setup and in migration 0002, if changing it is safe for databases that already ran it), or tolerate a concurrent creator (`EXCEPTION WHEN duplicate_object OR unique_violation`). Check whether any test pins the migration files' content. The same fix covers every other cluster-wide object created by a migration (other roles, `login-roles`).
- **Owns:** the scratch-database harness (`packages/db/tests/conftest.py` and the shared helper it uses), migration 0002 if needed (as a contract diff), and tests.
- **Acceptance:** a test starts N parallel migrations against a fresh scratch cluster or a server without the roles, and all succeed; `make check` passes on a brand-new PostgreSQL volume (`docker compose … down -v`, `make db-up`, `VIBESOAR_REQUIRE_DB=1 make check`), run on a scratch compose project, never the owner's stack. `make check`.

#### AN-131 A fresh clone's container path and demo reset work as the README says

- **Added 2026-11-30.** From the owner's fresh-laptop verification of `461cb7f`:
  1. `make docker-build` then `make docker-up` fails: the one-shot `content-repo` clones the host's `var/flows-repo`, which only `make demo-reset` (step `capabilities`) or `make demo-capabilities` creates (`fatal: repository '/flows-repo/var/flows-repo' does not exist`, exit 128). API, worker and web stay in Created.
  2. After `make dev` (or `docker-up`'s migrate) created the database, `make demo-reset CONFIRM=yes` refuses: "not marked as a KNOTS demo database". The marker (LR-9) protects a database the reset did not create, but here the local compose created it for the demo. The hint in `scripts/demo_reset.sh` runs `psql -d vibesoar`; the runbook's runs `psql -d postgres`.
  3. `make py-typecheck` and `make ts-typecheck`, named in CONTRIBUTING.md, have no `##` description, so `make help` does not list them.
- **Build:** design report first.
  - `make docker-up` on a fresh clone starts: the content repository exists or is created empty (a demo content repo with the shipped baseline), or `content-repo` tolerates its absence and the stack starts without demo content, saying so.
  - The local compose's PostgreSQL marks the database it creates for the demo (`knots-demo`) at creation, so `make demo-reset` works after `make dev` or `make docker-up` on the same local volume. A database not created by the local compose (an existing server, a homelab, a bank's) keeps needing the explicit marker. One hint text, the same in the script and the runbook.
  - `##` descriptions for `py-typecheck` and `ts-typecheck`.
- **Owns:** `infra/docker-compose.yml` (content-repo, the postgres init), `infra/` init scripts, `scripts/demo_reset.sh` (the hint) and its tests, `docs/runbook.md` (sections 2 and the marker); the `Makefile` as a contract diff.
- **Acceptance:** on a scratch compose project from a fresh clone: `make docker-build docker-up` ends healthy, `make dev`'s database then resets with `make demo-reset CONFIRM=yes` without a manual marker, a database without the local creation still refuses; `make help` lists both typecheck targets. `make check`.

#### AN-132 A migration login with CREATEROLE but without superuser can switch to the owner role

- **Added 2026-11-30.** Found by AN-130 on PostgreSQL 16: a login with `CREATEROLE` that is not a superuser, creating `vibesoar_owner` in `0010`, gets an implicit `ADMIN` membership with `SET false`. `pg_has_role(current_user, 'vibesoar_owner', 'MEMBER')` is then already true, so `0010` skips its `GRANT`, and `migrations/env.py`'s `SET LOCAL ROLE vibesoar_owner` fails for every later migration. A bank's DBA often hands out exactly such a login rather than a superuser.
- **Build:** design report first. The check asks whether the login may `SET` the role (`pg_has_role(…, 'SET')`), and the grant gives `SET TRUE` where it is missing (a new migration, never an edit of `0010`'s applied behaviour beyond what the contract allows). The README's migration-login paragraph says which privileges the migration login needs.
- **Owns:** `packages/db/src/vibesoar_db/migrations/` (a new migration), `packages/db/README.md`, tests in `packages/db/tests/`.
- **Acceptance:** a test creates a scratch `CREATEROLE NOSUPERUSER` login, migrates a scratch database to head with it from a server without the roles, and every migration after `0010` runs as `vibesoar_owner`; the scratch roles and database are dropped. `make check`.

#### AN-133 A fresh clone's make check finds its scenario server the way the README says

- **Added 2026-12-01.** Found by the orchestrator's rehearsal of the public update: a fresh export with `cp .env.example .env` fails `make check` at `flows-scenarios` ("FAIL scenarios: ScratchUnavailable: NoScenarioServer"), and `notebooks-test` fails every Silver, Gold, Decide and Enrich scenario the same way (73 of 91 notebooks). The README and CONTRIBUTING say the database tests use `VIBESOAR_TEST_DATABASE_URL`, else `.env`'s `VIBESOAR_DATABASE_URL`; pytest's conftests do, but `python -m vibesoar_worker.flows.scenarios run` and `python -m vibesoar_worker.notebooks test` read only `VIBESOAR_TEST_DATABASE_URL` from the environment, else `VIBESOAR_SCENARIOS_SERVER_URL`, which `.env.example` leaves commented out. The merge queue and CI export the variable, so only a stranger's first run meets it. The owner's first laptop verify stopped earlier (AN-130), so it never got this far.
- **Build:** design report first. The two CLIs' check commands (`run` and `test`, never the worker's runtime scenario server, LR-8) take the server in the conftests' order: `VIBESOAR_TEST_DATABASE_URL`, else the scenario server setting, else `.env`'s `VIBESOAR_DATABASE_URL`, with one shared function. Say how the last fallback stays local-development only (for example only with `VIBESOAR_ENVIRONMENT` `local` and loopback hosts, as `local_shared_server` does) and what it logs.
- **Owns:** `apps/worker/src/vibesoar_worker/flows/scenarios.py` (its CLI), `apps/worker/src/vibesoar_worker/notebooks/cli.py`, their tests, the flows and notebooks READMEs; `.env.example` as a contract diff if it must change.
- **Acceptance:** tests that fail today: each CLI with neither variable set and only a `.env` naming a loopback `VIBESOAR_DATABASE_URL` reaches that server; a non-local fallback is refused with a clear line. Proof: in a fresh clone of main (`git clone`, `cp .env.example .env`, `make setup`) with no `VIBESOAR_*` variable in the environment, `make flows-scenarios` and `make notebooks-test` pass. `make check`.
