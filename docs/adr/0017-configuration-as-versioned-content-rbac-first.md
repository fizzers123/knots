# ADR 0017: Configuration as versioned content, RBAC first

- Status: accepted (2026-11-02, the user accepted every open decision as recommended); C7 amended 2026-11-03 (BD-001, see "Amendment" below)
- Date: 2026-11-01
- Decided in: `docs/history/gaps/GAPS_BACKLOG.md`, GP-012 (design only); the user's open decisions are at the end
- To be implemented in: `docs/history/config/CONFIG_BACKLOG.md` (CF-001 to CF-040; later domains CF-050 to CF-055)
- Builds on: ADR 0011 (flows in git, four-eyes promotion), ADR 0015 (scenario tests, shadow runs, canaries, rollback), ADR 0016 (decision flows), ADR 0012 (`employee`), ADR 0006 (signed audit checkpoints), LV-040 (role activation)
- Changes nothing yet. Once accepted, it amends `packages/policy/README.md` ("Rules"): the rule tables move from Python literals to a versioned document, and the guardrails listed here stay in code

## Amendment (2026-11-03, BD-001): a mandatory justification instead of a change work item

The user's decision: "The change management system is external to this platform. Rename the fields to a mandatory justification." A platform admin reads no work item (G6, no business data), so no admin could ever name a readable `SVC-REQ` at deploy-test. C7 now reads:

- **Deploy to TEST and promotion require a justification**: plain text, trimmed, 20 to 2000 characters, no control characters (`vibesoar_contracts.config.Justification`; `config_versions.justification`, migration 0022). The deployer's is stored on the version; the promoter gives their own in `ConfigPromote`. It is never rendered as HTML and never logged; it is carried in the audit record of every step from deploy-test on (the step's own at deploy-test and promotion, the version's after that, including the loads) and in the evidence bundle. The bank's change reference, if any, belongs in that text.
- **The gate check `change_item` is now `justification`** (refusal `justification_missing`): the version has a valid justification and the promoter gave one. Nothing else in the gate changes, and no guardrail changes.
- **No work item is read, created or noted** for this life cycle. Each step writes exactly one audit record and **no activity entry**. This is the answer to the global rule "every mutating endpoint writes one audit record and one activity entry" for the admin life cycles of versioned content (configuration here, connectors in ADR 0018, reprocessing and layer backends in ADR 0019): there is no ticket to note them on, the hash-chained audit trail is the record of the change, and the evidence bundle is its view for internal audit.

The sections below are updated to match; where they said "change work item", read "justification".

## Amendment (2026-11-14, FT-093): a domain that cannot load fails closed only for its own routes; the SLA against the reporting clocks

**Where the 503 came from.** Since FT-040 every process runs one loader per domain, and the RBAC loader's snapshot is available only when every activated domain has a loadable version (`config_runtime.core.loader.ConfigLoader.snapshot`). The snapshot middleware (`config_runtime.middleware.PolicySnapshotMiddleware`) answered 503 `config_unavailable` to every request but `/healthz` and `/readyz` whenever the snapshot was not available, and `/readyz` failed. So a broken `sla` or `compliance` version stopped the whole API: ticket reads, the firewall module, JIT access, everything.

**The decision for the bank** (FT-093, 2026-11-14; NFR-12: a failure degrades one part, never the whole): a domain that cannot load fails closed **only for the routes that need it**, and every other route keeps working.

- **G16 stands.** A domain with an activation and nothing loadable decides nothing; the sources of before (the `sla_policies` table, the compliance data directory) and the shipped baseline never decide in its place (the alternative "fall back to the baseline" stays rejected).
- **`sla`:** creating a work item (every route and module of the API plans its clocks through `tickets.sla.select_policy`: tickets and children, the portal, the firewall changes, imports and recertifications, reports, advisories, the UEBA risk cases), a change of priority and the SLA policy list answer 503 `sla_config_unavailable` (`details.domain: sla`). **A work item is never created without its SLA.** Running clocks keep their stored due times.
- **`compliance`:** every compliance and reporting route (frameworks, regimes, deadlines, a work item's obligations and their clocks, assessments, drafts, submissions) answers 503 `compliance_config_unavailable`, after authentication, so an anonymous caller learns nothing of the domain's state.
- **RBAC** still refuses every request: nothing can be authorized without it. **`connectors`, `detection` and `response`** keep the refusal of every request until their consumers check the domain themselves (`config_runtime.scope.SCOPED` lists the scoped domains; adding one is one entry there and one check at its consumers).
- **Readiness:** `/readyz` stays 200 while only scoped domains are unavailable, with `status: degraded`, `checks.config: degraded` and `checks.configDegraded` naming the domains, so a load balancer keeps the process; `/healthz` is never refused. Refusals write nothing (no audit record, no activity entry), as every refusal.
- **The worker** still refuses every job while any domain is unavailable (`ConfigUnavailableError`); its jobs that create work items would otherwise need the same scoping. That is a follow-up, recorded in FT-093's report. *Closed by AN-049 (2026-11-20): a worker job binds the domains it needs and only those jobs are refused and retried; `connectors`, `detection` and `response` stay unscoped there too.*

**SLA3 against a shorter reporting deadline: it can happen, so the pair is a guardrail.** SLA3 holds an SLA version alone to a constant, 24 h for the assessment (`analyst-review`) of a critical or high incident, the earliest initial report of the shipped FINMA, ISG and DORA data. A `compliance` version may shorten a deadline (CMP3 bounds an offset from above only), for example ISG's initial report to 2 h after discovery, and an SLA version may give a high incident's assessment up to the 24 h; each is valid alone, and together the SLA would let the analyst assess after the report was due. So **the pair is checked whenever either domain is activated** (promotion, rollback, adoption, break-glass), against the PROD version of the other: every `analyst-review` target of a regulatory type and priority (SLA3's scope) must never be longer than the shortest offset from `discovered` of any deadline of a regime that applies to that type (CMP2 gives every first report one; a month counts as 28 days). Whichever domain is activated second is refused, 409 `sla_exceeds_reporting_clock` with `slaPaths` and `compliancePaths` (`vibesoar_api.config.crossdomain`). Before the other domain's first activation its sources of before decide, and the pair is checked at that activation. The shipped baselines pass (60 and 240 minutes against 24 h). The baseline activation on first start is not checked: it decides exactly what decided before. SLA3's scope (critical and high) is unchanged; a medium incident that is reportable is a question for compliance, not decided here.

**Adoption of an installation's own values.** `vs-config adopt` exists for `sla` (FT-040) and now for `compliance` (`vs-config compliance-export`, then `adopt --domain compliance`; the documents must compile to exactly what the data directory decides). Migration 0045 lets the database hold it: an adopted version 1 (a commit authored by KNOTS as version 1, never deployed or promoted) may start `in_prod`, as the baseline may, and a retired version that was activated returns to PROD by rollback or break-glass like a promoted one. Before 0045 the adoption's row was refused by the insert trigger, so FT-040's `adopt` could never succeed.

**The impact report of `response`** (FT-031's follow-up) lists, after the structural diff, what the candidate's values would do differently over the stored playbook runs of the last 30 days: per playbook and step, the runs a configured gate would stop, the runs over a configured blast radius, the runs that could not start, the runs that would render other values (area `playbook_config`, path `runs.<playbook>.<step>.<effect>`, counts only), as the `detection` report replays its standing rules (FT-030 2b).

## Context

The user asked for two things on 2026-11-01:

- "The RBAC things we discussed should at the end just be configurable by the admin."
- "The main config of the app should be versioned as well."

Earlier the same day the user changed one access rule themselves (GP-009: the SOC reads every firewall ticket, read only), and said they dislike rules that look like security by obscurity. They want rules that people can see, change and explain, not rules hidden in code.

Today every access rule is Python in `packages/policy`, made of pure functions with 232 test functions:

- `engine.RULES`: role → action → scope;
- `engine.TYPE_READ_RULES` (GP-009, branch `gp-009-soc-firewall-read`): read scope per ticket type;
- `engine.ROLE_MAX_RISK`;
- `four_eyes.ACTION_REQUIREMENTS`, `REQUEST_REQUIREMENTS` and `ROUTED_REQUIREMENTS`;
- `roles.STEP_UP_ROLES`, `MAX_DURATION` and `CONFLICT_MATRIX`;
- `jit.DEFAULT_AUTO_APPROVE_ROLES`;
- `need_to_know.ROLES_WITH_NEED_TO_KNOW`.

These are good engineering, but a bank cannot change one cell without a developer and a release. The rule also cannot be read by the people who own it: the CISO office, internal audit and the SOC lead.

Flows already have the life cycle a bank's change management accepts:

- git-backed versions;
- a test with full coverage;
- scenario tests;
- a TEST stage;
- shadow runs on PROD traffic;
- four-eyes promotion;
- canaries;
- rollback;
- a complete audit trail.

This ADR gives configuration the same life cycle, and makes RBAC its first domain.

A bank also needs, specifically for access changes:

- four-eyes;
- no self-escalation;
- a complete audit trail;
- a diff a person can review;
- a safe rollback;
- evidence for internal audit and FINMA.

FINMA Circular 2023/1 expects controlled ICT changes and a managed identity and access concept. ISO 27001 A.5.15 to A.5.18 and DORA Art. 9 ask for documented, reviewed access control.

Findings from reading the code. Each one shapes the design:

1. **The SQL half follows the tables.** `vibesoar_api.tickets.listing.reader_scope`, `queues/service.py`, `access/service.py`, `actions_api/service.py` and `actions_api/inbox.py` import `RULES` directly. A configurable policy must drive these lists too, or lists and single reads would disagree.
2. **Platform changes have a policy but no home.** `vibesoar_policy.platform_changes` (propose, a second admin decides, apply, for roles, groups, connectors, grants and settings) is not persisted or routed anywhere. This design replaces it for every kind that becomes a configuration domain.
3. **Need-to-know grants are never filled.** `Principal.grants` is set only in tests (policy README, "Open findings"). Nobody outside tests can read a `uebaHr` envelope unmasked today.
4. **Team membership has two sources.** The principal's teams come from the IdP's `groups` claim (`auth/claims.py`). The seed writes a separate `group_members` table (`seed/demo/org.py`) that some modules read (`access`, `identity`, `directory`, `activity/policy.py`). The two disagree in the demo: `rkeller` is in `malware-analysis` only in the seed.
5. **New features add actions.** GP-011 adds a topology read for `platform_admin`, `soc_lead` and `auditor`. A configurable policy needs an upgrade path for every new action a release brings. Otherwise each release either changes the bank's approved rules silently, or denies its own new feature.

## Decision

### 1. What is configuration, and where it goes

Configuration falls into five classes. Each has one home:

| Class | Home | Changed by | Versioned how |
| --- | --- | --- | --- |
| **Versioned content** (rules a bank tunes: access rules, routing, SLAs, reporting regimes) | the content repository, `config/<domain>/`, next to `flows/` | the content life cycle (section 2) | git commits, KNOTS version records, four-eyes promotion |
| **Identity facts** (who is who, eligible roles, teams, clearance) | the bank's IdP and IdM (Keycloak in the demo) | the IdM's own joiner, mover and leaver process and its recertification | the IdM's audit; KNOTS records every change it sees (`directory.roles_synced`) |
| **Operational data** (tags on items, need-to-know grants on one ticket, an automation switched on) | the database, through audited routes with their own four-eyes | the people of the process | the audit trail |
| **Deployment settings** (where things run, security floors) | environment (`*/settings.py`, `.env`, compose, homelab env) | operations, through the bank's own deployment change process | the deployment repository |
| **Secrets** | the secrets provider | operations | never in content, the database, logs or the API (NFR-08) |

The inventory of today's configuration:

| What | Lives today | Changed today by | Becomes |
| --- | --- | --- | --- |
| Role → action scopes, per-type read scopes, risk ceilings | `packages/policy/src/vibesoar_policy/engine.py` (`RULES`, `TYPE_READ_RULES`, `ROLE_MAX_RISK`) | developer and release | content, domain `rbac` (`roles.yaml`) |
| Approval requirements | `four_eyes.py` (`ACTION_REQUIREMENTS`, `BLAST_RADIUS_STEP`, `REQUEST_REQUIREMENTS`, `ROUTED_REQUIREMENTS`, `ACCESS_SESSION_REQUIREMENT`, `RECLASSIFY_DOWNGRADE_REQUIREMENT`) | developer | content `rbac` (`approvals.yaml`) above floors in code |
| Role activation | `roles.py` (`ROLE_ORDER`, `STEP_UP_ROLES`, `MAX_DURATION`, `CONFLICT_MATRIX`, `STANDING_ROLES_MAX_UNCONFIRMED`) | developer | content `rbac` (`activation.yaml`) above floors in code |
| JIT allowlists | `jit.py` (`DEFAULT_AUTO_APPROVE_ROLES`, `AUTO_APPROVE_PRIORITIES`) | developer | content `rbac` (`activation.yaml`, `jit`) |
| Need-to-know roles | `need_to_know.py` (`ROLES_WITH_NEED_TO_KNOW`) | developer | content `rbac` (`attributes.yaml`) below a ceiling in code; `ALWAYS_RESTRICTED` stays code |
| Portal types | `engine.PORTAL_TYPES` | developer | content `rbac` (`roles.yaml`, `employee.portalTypes`) within the types the portal implements |
| Canary readers, masked CID readers | `testing.TEST_ITEM_READERS`, `engine.MASKED_CID_READERS` | developer | **stay code** (guardrails G8 and G3) |
| Teams and their capability | `assignment_groups`, seeded by `seed/demo/org.py` and `apps/worker/src/vibesoar_worker/detection/routing.yaml` | seed | content `rbac` (`attributes.yaml`, `teams`: id, name, capability, IdP groups) |
| Team membership | the IdP `groups` claim; a seeded copy in `group_members` | IdP admin; seed | **stays IdP**. `group_members` becomes a cache written from validated tokens, like `users.roles` (RA-15) |
| Eligible roles, clearance, default role | Keycloak realm `infra/keycloak/import/vibesoar-realm.json` (realm roles, user attributes `clearance`, `knots_default_role`) | IdP admin | **stays IdP**. KNOTS content holds rules, never assignments of people |
| Need-to-know grants | `Principal.grants`, never filled (finding 3) | nobody | rule "team X holds topic Y": content `rbac` (`attributes.yaml`); per-ticket grants: operational data, later |
| Vulnerability SLA days | `policy/sla.py` (`VULNERABILITY_SLA_DAYS`) | developer | content, domain `sla` (later, CF-051) |
| SLA policies | `sla_policies`, seeded from `seed/demo/org.py` (no route) | seed | content `sla` (later) |
| Detection routing and suppressions | `apps/worker/src/vibesoar_worker/detection/routing.yaml`, `suppressions.yaml` | developer and release | content, domain `detection` (later, CF-050; a suppression can hide signals) |
| Reporting regimes, control frameworks | `packages/compliance/src/vibesoar_compliance/data/{regimes,frameworks}/*.yaml` (`VIBESOAR_COMPLIANCE_DATA_DIR`) | developer and release | content, domain `compliance` (later, CF-052), owner approval by compliance |
| Step providers | `step_providers`, seeded | seed | content, domain `connectors` (later, CF-053) |
| Connector instances | env (`VIBESOAR_DEMO_CONNECTORS`, `VIBESOAR_MOCK_WORLD_URL`), `secrets_ref` | operations | endpoints and secret **references** → content `connectors` (later); secrets never |
| Automation rules | definitions in code (`vibesoar_worker.flows.automations.BUILTIN_RULES`), on/off in `automation_rules` (four-eyes by SOC leads), scenarios in `flows/automations/` | developer; SOC leads switch | definitions → content, domain `response` (later, CF-055); switching stays operational with its four-eyes |
| Response playbooks | `apps/worker/src/vibesoar_worker/playbooks/library/*.yaml` | developer | content `response` (later) |
| Canary definitions | `apps/worker/src/vibesoar_worker/canary/definitions.yaml` | developer | content next to each flow (later) |
| Flows and their scenarios | content repository `flows/` (`VIBESOAR_FLOWS_REPOSITORY`; demo `var/flows-repo`) | ADR 0011 and 0015 | unchanged: the model this ADR copies |
| Team tag catalog | `tags`, `createTag` / `updateTag` (`soc_lead`), audited | SOC leads | **stays operational data** (open decision 9) |
| Behaviour settings in env | `VIBESOAR_FLOWS_SHADOW_BATCHES`, `VIBESOAR_FLOWS_AUTHOR_DOMAINS`, `VIBESOAR_AUTOMATIONS_FLOW_ORIGIN_PLAYBOOKS`, `VIBESOAR_DETECTION_ESCALATION_BUDGET_PER_HOUR`, `VIBESOAR_DETECTION_ESCALATE_SEVERITY`, `VIBESOAR_SIGNALS_RETENTION_DAYS`, `VIBESOAR_ACCESS_APPROVAL_TIMEOUT_MINUTES` | operations, per process | content, domain `platform` (later, CF-054); the env keeps the bounds |
| Deployment settings | hosts, ports, URLs, OIDC issuer and client, `VIBESOAR_TRUSTED_PROXIES`, CORS, HSTS, rate limits, database URLs, sandbox limits (`VIBESOAR_FLOWS_MEMORY_MB`, `..._RUN_TIMEOUT_SECONDS`), audit chain id and checkpoint file, MFA `acr` and `amr` values, session idle and absolute limits | env | **stay deployment settings**. They describe the installation or are security floors that the app must not be able to lower |
| Demo switches | `VIBESOAR_AUTH_DEMO_PASSWORD_ONLY`, `VIBESOAR_AUTH_LOCAL_DEV_SKIP_MFA`, `VIBESOAR_DEMO_CONNECTORS` | env | **stay env**, never content: they weaken NFR-03 |
| Workflows per ticket type | `packages/contracts/src/vibesoar_contracts/workflows.py` | developer | **stay code**: states are referenced by code |
| The rules of the configuration pipeline itself | new | — | **code** (guardrail G17) |

### 2. The model: domains as versioned documents, one life cycle

**A domain** is a folder of YAML documents in the content repository: `config/rbac/` first.

- It has a schema in code: `vibesoar_policy.config` for `rbac`.
- It has a **compiler** to a typed value (`PolicySet` for `rbac`).
- It has **guardrails** in code that the compiled value must satisfy.
- It has a **regression suite** in content (`config/<domain>/tests/*.yaml`), next to a guardrail suite in code.

**The content repository** is the repository flows already use (`VIBESOAR_FLOWS_REPOSITORY`, demo `var/flows-repo`), with a new folder `config/`. `knots.repository.FlowRepository` is generalised to `ContentRepository`, which reads any path at a commit (an additive change). The same author mapping applies (`VIBESOAR_FLOWS_AUTHOR_DOMAINS`), and so do the same hash checks before deploy and promote. The same residual applies too: the local git mock trusts the author git records (KT-N7), and GitLab with verified pushers or signed commits is required before production.

**A version** is a commit that changes `config/<domain>/`. Its record holds:

- the commit;
- the SHA-256 of the domain's files at that commit;
- the **compiled value** as canonical JSON, with its own SHA-256;
- its status.

The API and the worker never read git on a request. They load the compiled value of the active version from the database and check its hash.

**Life cycle.** Each step is audited, and reports carry ids, counts, paths and case ids, never record values:

1. **Author.** A platform admin commits the change. In the demo, the UI editor can write the commit for them (open decision 2).
2. **Sync** (`config.sync`) registers the commit as a `draft`. Validation runs immediately:
   - the schema: strict, unknown keys refused, safe loader, no anchors, aliases or tags, at most 256 KiB;
   - the compile;
   - the **guardrail suite** (code);
   - the domain's **regression suite** (content).

   The version becomes `validated`, or `invalid` with schema paths and case ids.
3. **Deploy to TEST** (`config.deploy`): any platform admin, the author included, for a `validated` version. They give the **justification** (open decision 7, amended by BD-001). From here on every step writes one audit record that carries it, and no activity entry: there is no work item. The version becomes `in_test`, and two things start:
   - **Shadow evaluation**, the TEST stage of configuration. Every authorization decision made in PROD (`vibesoar_api.authz` and the worker's policy calls) is also evaluated with the candidate. The pure function costs microseconds, and its answer is thrown away. What is kept is counts per minute: `same`, `newly_allowed` and `newly_denied`, broken down by role, action, ticket type and reason pair. No user id, ticket id or value is kept.
   - **The impact report**, "what changes for whom", described in section 3.
4. **Owner approval** (`config.approve_owner`) when the impact report shows anyone gaining a permission. It comes from an `approver` who is a member of the owner team named in deployment settings (`VIBESOAR_CONFIG_OWNER_GROUP`, demo `ciso-office`), who is not the author and who gains nothing from the change.
5. **Promote to PROD** (`config.promote`): a platform admin who is not the author, not a contributor since the PROD version, not the deployer, and not a gainer. They confirm:
   - the commit;
   - the compiled hash;
   - the impact report hash;
   - the shadow evaluations they reviewed;
   - for a narrowing, whether the previous version may ever come back in one click (`restorePrevious: allowed | blocked`).

   The gate is in section 5. The previous PROD version is retired.
6. **Activation.** One row in `config_activations` is the switch. Every API and worker process polls it (at most every 5 s), loads the compiled value, checks its hash, runs the guardrail suite and the version's regression suite **in that process**, and only then swaps. Each request reads the policy once, at its start, so a request never mixes two versions. Each process reports its loaded version (`config_loads`, `/readyz`, `knots_config_version_info{domain,version}`). The promote page shows "loaded by 3 of 3 processes". If a process refuses to load (a hash mismatch or a failing suite), it keeps the old version, writes `config.load_refused`, and the new version becomes `degraded`.
7. **Degraded and rollback.** A version is `degraded` when a process refused it, or when a platform admin or SOC lead marks it so with a reason (`config.mark_degraded`), for example "SOC L1 lost their queue". Rollback (`config.rollback`) is one click by any platform admin, without a second person, as for flows (ADR 0015), but only under all of these conditions:
   - it starts from a `degraded` version;
   - it goes only to the immediately previous PROD version;
   - that version still passes **today's** guardrails and the regression cases marked `pinned` in the current suite;
   - its promotion did not record `restorePrevious: blocked`.

   Any other return to older content is a new commit through the whole life cycle.
8. **Evidence** (`config.evidence_read`, auditors and platform admins) for every version, as one exportable bundle:
   - the commit and author;
   - the structural diff;
   - the impact report;
   - the shadow summary;
   - the guardrail and regression results;
   - the approvals with their times;
   - the justification;
   - the activation, and the processes that loaded it;
   - any rollback.

   **Point in time:** `config_activations` is append-only, so "which rules were in force on 2026-11-15 at 10:00" is one query, and the policy can be re-evaluated against that version.

**Every audit record carries `policyVersion`** (next to `actorRoles`, through the same `before_flush` hook of `kernel/events.py`). Internal audit can therefore tie every decision KNOTS made to the RBAC version in force.

**Approvals in flight.** A request or action run records the RBAC version in force when it entered `waiting_for_approval`. Its decision uses the **stricter** of that version's requirement and the current one. A change can add approval steps to waiting items, but can never remove steps from them.

**Releases bring new actions** (finding 5). Each KNOTS release ships its baseline document and, for each new action or schema change, a **config migration**. The upgrade proposes it as a candidate version authored by KNOTS (`config.upgrade_proposed`), which goes through the normal four-eyes. Until it is promoted, the new feature is denied for everyone (fail closed), and `/readyz` warns `config_upgrade_pending`. The release check `vs-config check` compiles the PROD version against the new code before the deploy. A version that would no longer compile blocks the upgrade, instead of failing at start.

### 3. RBAC, the first domain

**What the admin may configure:**

- per role, the scope of each action (`global`, `work`, `involved`, `approval`, `provenance`, `named`, `raised`, `linked`; the vocabulary and its meaning stay code);
- per role and ticket type, a wider read scope (GP-009's shape);
- per role, the risk ceiling for requesting actions;
- the approval steps per action risk class and per request type, routed approvals, JIT approval and the downgrade approval, above the floors;
- role activation: the default order, the step-up roles, maximum durations and extra conflicts, above the floors;
- JIT auto-approval allowlists;
- teams: KNOTS team ↔ IdP groups, and capability;
- the clearance claim;
- need-to-know topics (which roles may hold one, which teams hold it);
- the portal types.

**Rules, not people.** The document never names a person. Who holds `soc_lead`, who is in `soc-l2` and who has `confidential` clearance stays in the IdP and IdM, with the bank's own access recertification. This keeps one source of truth for identity, and keeps the document free of personal data.

#### The sample document: RBAC version 1 reproduces today exactly

`config/rbac/roles.yaml`. Every value below is today's `engine.RULES`, `ROLE_MAX_RISK` and `PORTAL_TYPES`, plus GP-009's `TYPE_READ_RULES`:

```yaml
# KNOTS access rules, domain rbac, schema 1. Missing means denied.
# Version 1 reproduces packages/policy on main after GP-009, without any change.
schemaVersion: 1
roles:
  analyst_l1:
    kind: business # fixed per role in code; the compiler refuses a different kind
    maxActionRisk: medium
    actions:
      ticket.read: provenance # involved, plus internal requests behind rules your tickets touch
      ticket.watch: provenance
      ticket.create: global
      ticket.update: work
      ticket.transition: work
      ticket.assign: work
      ticket.reclassify: work
      ticket.comment: involved
      cid.reveal: work
      action_run.request: work
      signal.read: global
      shift_handover.read: work
      shift_handover.create: work
      shift_handover.acknowledge: work
      inventory.read: global
      tag.read: global
    readByTicketType: # widens ticket.read (and so ticket.watch) for these types only
      firewall_request: global # GP-009, decision of the user 2026-11-01
      firewall_change: global
      rule_recertification: global
  analyst_l2:
    kind: business
    extends: analyst_l1 # the compiled table is what is reviewed, never the text
    maxActionRisk: high
    actions:
      access_session.request: work
      action_run.decide: global
  incident_responder:
    kind: business
    extends: analyst_l2
    maxActionRisk: critical
  soc_lead:
    kind: business
    extends: analyst_l2
    maxActionRisk: high
    actions:
      automation.read: global
      automation.enable: global
      automation.disable: global
      automation.test_run: global
      shift_handover.read: global
      shift_handover.create: global
      shift_handover.acknowledge: global
      flow.read: global
      source_stats.read: global
      canary.read: global
      tag.manage: global
  approver:
    kind: business
    actions:
      ticket.read: approval
      ticket.watch: approval
      ticket.create: global
      ticket.comment: approval
      signal.read: linked
      cid.reveal: involved
      ticket.decide: global
      ticket.reclassify_decide: global
      action_run.decide: global
      access_session.decide: global
      inventory.read: global
      tag.read: global
  auditor:
    kind: auditor # read only: the compiler refuses every mutating action
    actions:
      ticket.read: global
      audit.read: global
      audit.export: global
      signal.read: linked
      flow.read: global
      automation.read: global
      shift_handover.read: global
      inventory.read: global
      canary.read: global
      tag.read: global
  platform_admin:
    kind: admin # no business data: the compiler refuses every ticket, signal, handover and inventory action
    actions:
      platform.read: global
      platform.configure: global
      platform.decide: global
      platform.apply: global
      source_stats.read: global
      flow.read: global
      flow.sync: global
      flow.deploy: global
      flow.promote: global
      flow.toggle: global
      flow.test_run: global
      flow.rollback: global
      automation.read: global
      canary.read: global
  employee:
    kind: portal # requester view only; never a business role
    portalTypes: [security_report, access_request, firewall_request]
    actions:
      portal.create: global
      ticket.read: named
      ticket.watch: named
      ticket.comment: raised
      ticket.decide: global # only steps routing assigned to them (approvals.yaml, routed)
```

`config/rbac/approvals.yaml`, which is today's `four_eyes` tables:

```yaml
schemaVersion: 1
# Steps run in order. Requester, creator and the person a request is for never approve,
# one person fills at most one step, one rejection ends it: code, not here (G4).
roleSets:
  approver: [approver]
  senior: [analyst_l2, incident_responder, soc_lead, approver]
  responder_or_approver: [incident_responder, approver]
actionRuns: # by the action's risk class; floors: medium 1, high 1, critical 2 (last: approver)
  low: []
  medium: [{ roles: senior }]
  high: [{ roles: responder_or_approver }]
  critical: [{ roles: responder_or_approver }, { roles: approver }]
  blastRadiusStep: { roles: responder_or_approver } # always added over the limit (NFR-16)
requests: # scope: any | assignment_group | data_owner | assigned
  firewall_request: [{ roles: approver, scope: data_owner }, { roles: approver, scope: assignment_group }]
  firewall_change: [{ roles: approver, scope: data_owner }, { roles: approver, scope: assignment_group }]
  rule_recertification: [{ roles: approver, scope: data_owner }]
  access_request: [{ roles: approver, scope: data_owner }, { roles: approver }]
  joiner: [{ roles: approver }]
  mover: [{ roles: approver, scope: data_owner }]
  leaver: [] # only removes access
  access_review: [{ roles: approver, scope: data_owner }]
  service_request: [{ roles: approver }]
  security_exception: [{ roles: approver }]
routed: # when routing assigned every step to a distinct person (ADR 0012)
  access_request:
    - { roles: [employee, approver], scope: assigned } # line manager
    - { roles: [employee, approver], scope: assigned } # service owner
accessSession: [{ roles: approver }]
reclassifyDowngrade: [{ roles: approver, scope: data_owner }]
```

`config/rbac/activation.yaml` and `config/rbac/attributes.yaml` (abridged where marked):

```yaml
# activation.yaml: today's vibesoar_policy.roles and jit
schemaVersion: 1
defaultOrder: [employee, analyst_l1, analyst_l2, incident_responder, approver, soc_lead, auditor, platform_admin]
stepUp: [approver, incident_responder, soc_lead, auditor, platform_admin] # floor: at least these
maxDuration: # ceilings: 8h business and auditor, 4h platform_admin
  { employee: 8h, analyst_l1: 8h, analyst_l2: 8h, incident_responder: 8h, approver: 8h, soc_lead: 8h, auditor: 8h, platform_admin: 4h }
extraConflicts: [] # "auditor alone" and "platform admin separate" are code (G6, G7)
standingRolesMaxUnconfirmed: 30d # ceiling 30d
jit:
  autoApprovePamRoles: [workstation_admin, edr_live_response] # only roles the PAM catalog marks auto-approvable
  autoApprovePriorities: [high, critical]
---
# attributes.yaml
schemaVersion: 1
teams: # KNOTS team <- IdP groups (today the same names); capability gates unlinked signal reads
  soc-l1: { name: SOC L1, capability: detection, idpGroups: [soc-l1] }
  soc-l2: { name: SOC L2, capability: detection, idpGroups: [soc-l2] }
  soc-leads: { name: SOC Leads, capability: orchestration, idpGroups: [soc-leads] }
  network-security: { name: Network Security, capability: firewall_policy, idpGroups: [network-security] }
  insider-risk: { name: Insider Risk, capability: ueba, idpGroups: [insider-risk] }
  # ... iam, malware-analysis, vulnerability-management, service-desk as seeded today
  # knots-canary is a system team in code: it can never be listed or mapped (G8)
clearance:
  claim: clearance # IdP user attribute; anything else, or missing, is internal (code)
needToKnow:
  hr:
    roles: [analyst_l1, analyst_l2, incident_responder, soc_lead, approver] # ceiling in code
    grantedToTeams: [] # today nobody holds it (finding 3); the demo change v2 proposes insider-risk
```

The demo's first change through the pipeline (CF-040) is **v2**: `needToKnow.hr.grantedToTeams: [insider-risk]`. It is a real gain for `pfrei`, so it shows the impact report, the owner approval and the shadow evaluation. It closes finding 3 for the demo, once the user agrees (open decision 14).

#### Guardrails that stay in code

No document can switch these off. The compiler refuses a document that breaks one (`invalid`, with the path), and the loader checks them again in every process. The rules that govern changes to the rules are themselves outside the document.

| # | Guardrail in code | What the document may do | Why it is code |
| --- | --- | --- | --- |
| G1 | **Deny by default.** The compiler emits only grants; a role, action, scope, type or key that is unknown is a schema error, never ignored; missing is denied | add and remove grants | A typo must fail closed. NFR-04 |
| G2 | **Classification cap.** `clearance()`, the `vibesoar.max_classification` RLS setting and the masked read; a subject without a business role is held at `internal`; the claim default is `internal` | name the claim | NFR-07; the database enforces it independently of the API, and must stay independent of any document the API loads |
| G3 | **CID masking and reveal.** `cid.reveal` needs `cid` clearance in scope or `reveal:ticket:<id>`; the serializers fail closed (`authz/serializers.py`); `MASKED_CID_READERS`; the masked fields floor (`title`, `descriptionMd`); never in logs or notifications | narrow who reveals; scope at most `involved` | Banking secrecy; masking is output encoding, not a rule |
| G4 | **Four-eyes and SoD.** Requester, creator and the person it is for never approve; one person, one step; one rejection ends it; compared by user id (R4); floors per risk class (medium 1, high 1, critical 2 with the last an `approver`), per request type (firewall request and change 2 including the data owner; access request 2; every other approvable type 1; leaver 0); the blast-radius step always; approval steps only for business roles (and `employee` for `assigned`) | add steps; choose among business roles | NFR-05, NFR-16; the core of the bank's control system |
| G5 | **No self-approval and no self-escalation.** Platform changes and promotions follow `promotion_four_eyes` (not the author, a contributor or the deployer); nobody in the impact report's gainers promotes or owner-approves | — | NFR-05: "admins cannot approve their own changes" |
| G6 | **`platform_admin` has no business data.** No ticket, signal, entity, handover or inventory action; clearance held at `internal`; never active with a business role; only the audited per-ticket `reveal:ticket:<id>` lifts it for one ticket | — (open decision 5) | NFR-04; a role property everywhere (policy, RLS, grants) |
| G7 | **`auditor` is read only and alone.** No mutating action; never active with another role but `employee` | narrow what auditors read | NFR-04; independence of internal audit |
| G8 | **Canary items are read only.** `_test_item` decides first; readers ⊆ `soc_lead`, `auditor`; nobody sets or removes `testing`; `knots-canary` has no members and no IdP group | — | LT-C1, LT-C6: a rule must never hide or freeze a real incident |
| G9 | **`employee` is portal only.** Not a business role; scopes `named` and `raised` only; no grants; portal types ⊆ the types the portal implements | narrow the portal types | ADR 0012: thousands of accounts, some compromised |
| G10 | **Audit.** Every write; every read of sensitive data (CID, HR envelopes, `role_activations`, simulations); `policyVersion` on every record; the hash chain and checkpoints | — | NFR-06; the evidence must not depend on the thing it audits |
| G11 | **Watches and mentions never grant access** | — | Security review M1 and L1 |
| G12 | **Activation floors.** Step-up for `approver`, `incident_responder`, `soc_lead`, `auditor` and `platform_admin` within 5 min; durations at most 8 h (4 h admin); JIT at most 240 min; auto-approval never for a PAM role the catalog marks tier 0 | add step-up roles; shorten; add conflicts | NFR-03; LV-040 R2 and R3 |
| G13 | **Need-to-know.** `ALWAYS_RESTRICTED` (`uebaHr`); never unmasked for `auditor` or `platform_admin`; holders ⊆ the ceiling | choose holders and teams | NFR-07, HR data |
| G14 | **Scope semantics and resource kinds.** What `work` or `provenance` means, and which kinds an action applies to (`ACTION_KINDS`) | use them | Their SQL twin (`reader_scope`) is generated from enums only; no string from a document reaches SQL |
| G15 | **Session limits and MFA.** 15 min idle and 8 h absolute as ceilings; `acr` and `amr` values | — (env with bounds) | NFR-03 |
| G16 | **Fail closed on load.** An unreadable, unverifiable or failing version is never loaded; with no loadable version, `/readyz` fails (`config_unavailable`) | — | NFR-12: a broken document must never mean "allow" |
| G17 | **The configuration pipeline's own rights.** `config.*` actions, who promotes, the owner team (`VIBESOAR_CONFIG_OWNER_GROUP`), the gate | — | A document must never be able to change who approves documents |

The guardrails are an allowlist of what the document may express. A guardrail exists as **one function in code**, called by the compiler, by the loader and by `can()` where it applies today. It is not a second copy of the rule.

#### "What would this person see and do": the simulation

The impact report and the simulation are pure functions in `vibesoar_policy.config.impact`, fed by the API with directory facts and counts.

**Impact report** (`POST /config/rbac/versions/{version}/impact`, computed when the version is deployed to TEST, stored with its SHA-256):

1. **Structural diff** of the compiled tables, as role × action × ticket type: scope before → after; approval steps before → after; activation and attribute changes. Each line is marked `wider`, `narrower` or `both`, using the containment table of the scopes in code (`global` ⊇ every scope; `approval` ⊇ `involved` ⊇ `work`; `provenance` ⊇ `involved`; `named` ⊇ `raised`). A pair that does not contain the other counts as wider.
2. **People.** For every active person in the directory, and every role set they can hold (`roles.reachable_role_sets` over their eligible roles), it lists the permissions gained and lost, as (action, ticket type, scope). For reads it also gives the change in the **number** of work items readable, by type and classification. This is computed with each version's `reader_scope` under the person's clearance, in row level security. These are the **gainers** and **losers** (user ids and role names).
3. **Totals.** People gaining, people losing, and the largest read change.

**Simulation** (`POST /config/rbac/simulations`):

- Input: `{ userId, roles?, version: "candidate" | "prod" | <id>, ticketId? }`.
- Output, for that person: their eligible roles, the role sets they can activate, the conflicts and the step-ups. Then, for each ticket type:
  - work items readable, as counts by classification (`internal`, `confidential`, `cid` masked, `cid` revealed);
  - each action with its scope;
  - the approval steps they could fill.

  Every line shows PROD and the candidate side by side, with the differences marked.
- With `ticketId`, it also shows the decision and reason code of each action on that one item, PROD against the candidate. This is only allowed when the **caller** can read that item under PROD. Otherwise the answer is 404, so the simulation is never an oracle.
- Who may run it:
  - `platform_admin`: counts only, never a `ticketId`;
  - `auditor`;
  - members of the owner team;
  - `soc_lead`, for people of their teams.
- Every simulation is audited (`access.simulated`: caller, subject user id and version, never the results), because it reads a person's access profile.

#### The access regression suite

There are two suites. A candidate must pass both.

**The guardrail suite** (code, `vibesoar_policy.config.guardrails`, cannot be edited by any document). It is a sweep over every compiled candidate:

- every role set one person eligible for every role can hold (`reachable_role_sets`);
- × every action;
- × a synthetic resource grid: every ticket type × classification × relation (none, team, assignee, requester, creator, data owner, requested-for, watcher, mentioned, approver) × canary item or not.

That is about half a million decisions, a few seconds of pure Python. It asserts the invariants G1 to G13, for example:

- no `platform_admin`, `employee` or `auditor` set is allowed what its kind forbids;
- a watcher or mentioned person never gains a read;
- a requester never decides their own request;
- a canary item allows only reads, for `soc_lead` and `auditor`;
- nothing above clearance is read unmasked.

The same sweep runs on the baseline in CI. If today's rules ever broke a guardrail, that would be a finding to fix in code, never a reason to soften the guardrail.

**The bank's suite** (content, `config/rbac/tests/*.yaml`). It holds named cases with a reason, written in the bank's words. Removing a case is refused (409 `access_case_removed`, as for scenarios in ADR 0015). Changing a case's expectation is listed in the gate and needs the owner approval. Cases marked `pinned: true` also guard rollbacks. Version 1 ships about 60 cases translated from today's policy tests: the portal, four-eyes, CID, canaries, admin and auditor, and GP-009. For example:

```yaml
# config/rbac/tests/soc-firewall-read.yaml
suite: soc-firewall-read
why: GP-009, decision of the user on 2026-11-01 (no security by obscurity)
people: # synthetic subjects, never real users
  l1: { roles: [analyst_l1], teams: [soc-l1], clearance: confidential }
  l2: { roles: [analyst_l2], teams: [soc-l2], clearance: confidential }
  admin: { roles: [platform_admin], teams: [platform], clearance: internal }
resources:
  fw-request: { kind: ticket, type: firewall_request, state: waiting_for_approval, classification: internal, team: network-security }
  fw-confidential: { like: fw-request, classification: confidential }
  access-request: { kind: ticket, type: access_request, state: open, classification: internal, team: iam }
cases:
  - { id: l1-reads-any-fw-request, who: l1, do: ticket.read, on: fw-request, expect: allow, pinned: true }
  - { id: l1-watches-fw-request, who: l1, do: ticket.watch, on: fw-request, expect: allow }
  - { id: l1-never-comments, who: l1, do: ticket.comment, on: fw-request, expect: deny, reason: out_of_scope }
  - { id: l2-never-approves, who: l2, do: ticket.decide, on: fw-request, expect: deny, reason: no_rule }
  - { id: l2-reads-confidential-with-clearance, who: l2, do: ticket.read, on: fw-confidential, expect: allow }
  - { id: identity-requests-keep-the-trail, who: l2, do: ticket.read, on: access-request, expect: deny, reason: out_of_scope, pinned: true }
  - { id: admin-no-business-data, who: admin, do: ticket.read, on: fw-request, expect: deny, reason: no_rule, pinned: true }
```

The runner (`vibesoar_policy.config.suite`) is pure. It runs at sync, at every load in every process (the canary of configuration), and in CI (`make config-test`). Results name case ids and reasons, never values.

### 4. Migration from the code tables, without a behaviour change

1. **One value for every table (CF-010).** The tables of `engine`, `four_eyes`, `roles`, `jit` and `need_to_know` move verbatim into one frozen `PolicySet`, `BASELINE`. Every decision function reads `active_policy()`, a `ContextVar` that defaults to `BASELINE`. The module names `RULES`, `ROLE_MAX_RISK` and the rest stay as aliases of `BASELINE`, for the tests that iterate them. A lint ban forbids decision code from reading them. The same commit writes a **golden snapshot** of today's tables, `packages/policy/tests/golden/policy-2026-11.json` (canonical JSON). **Proof:** the existing policy tests and API tests pass unchanged.
2. **The document and its compiler (CF-011).** The baseline document `packages/policy/src/vibesoar_policy/config/baseline/rbac/*.yaml` is the sample above. The proof has four parts:
   - `compile(baseline) == BASELINE`, and its canonical JSON equals the golden snapshot byte for byte;
   - the **whole** `packages/policy/tests` suite runs twice, with `active_policy()` set to the code tables and to the compiled document (an autouse fixture parametrised `code` / `config`);
   - the authorization tests of the API (`apps/api/tests/{tickets,queues,access,actions_api,roles,entities,signals,activity}`) run again in CI with `VIBESOAR_POLICY_SOURCE=baseline-document` (job `policy:config-equivalence`);
   - the guardrail suite passes on the baseline.

   No test is changed or weakened.
3. **The consumers (CF-012).** `reader_scope`, the queues, JIT and the action inbox read `active_policy()` instead of importing `RULES`. Proof: their tests unchanged.
4. **Version 1 in the database (CF-020).** On first start with no activation, the API activates the shipped baseline as `rbac` version 1, with status `in_prod`, promoted by KNOTS and audited as `config.baseline_activated` with the compiled hash. No four-eyes is needed, because it is byte-identical to the code that ran before. The demo reset commits the same files to `var/flows-repo/config/rbac/`, so the first change has a parent to diff against.
5. **Cut-over (CF-011, last step).** The Python literal tables are deleted. `BASELINE` is the compiled packaged document. The golden test stays forever, as the record that the migration changed nothing.

### 5. Concretely: routes, tables, roles

**Routes** (`apps/api/src/vibesoar_api/config/`, prefix `/config`; refusals are 409 with the failing check, or 403 for four-eyes reasons):

| Route | Who | What |
| --- | --- | --- |
| `GET /config/domains` | `platform_admin`, `soc_lead`, `auditor` | domains with their PROD and TEST versions and the loaded state per process |
| `POST /config/{domain}/sync` | `platform_admin` | register new commits as versions; validation queued |
| `GET /config/{domain}/versions`, `.../versions/{v}` | readers | the documents, the compiled view, checks and status |
| `GET .../versions/{v}/diff?against=prod\|{v}` | readers | structural diff (compiled) and text diff |
| `POST`, `GET .../versions/{v}/access-test-runs` | `platform_admin`; readers | run and read both suites |
| `POST .../versions/{v}/deploy-test` | `platform_admin` | `validated` → `in_test`, with the justification; starts shadow evaluation and the impact report |
| `GET .../versions/{v}/shadow-evaluation` | readers | counts per role, action, type and reason pair |
| `GET .../versions/{v}/impact` | readers (admins without read counts) | the impact report and its hash |
| `POST /config/rbac/simulations` | see section 3 | one person, PROD against the candidate; audited |
| `POST .../versions/{v}/approve-owner` | `approver` in `VIBESOAR_CONFIG_OWNER_GROUP`, not the author, not a gainer | owner approval of a wider change |
| `GET .../versions/{v}/promotion-gate` | readers | the checks with evidence |
| `POST .../versions/{v}/promote-prod` | another `platform_admin` | `ConfigPromote`: commit, compiled hash, impact hash, reviewed shadow ids, justification, `restorePrevious` |
| `POST .../versions/{v}/mark-degraded` | `platform_admin`, `soc_lead` | with a reason |
| `POST /config/{domain}/rollback` | `platform_admin` | `ConfigRollback`: confirmed from and to |
| `GET .../versions/{v}/evidence`, `GET /config/{domain}/as-of?at=` | `auditor`, `platform_admin` | the evidence bundle; the version in force at a time |

**The promotion gate** (`vibesoar_policy.config.gate.config_promotion_allowed`, shown like `PromotionGate`):

| Check | Passes when |
| --- | --- |
| `schema` | the version compiled (`validated`) |
| `guardrails` | the guardrail suite passed on exactly this compiled hash |
| `access_suite` | every case of the bank's suite passed; none removed; changed expectations listed |
| `shadow` | completed shadow evaluation against the current PROD version of at least 24 h **and** 1000 decisions (`VIBESOAR_CONFIG_SHADOW_MIN_HOURS`, `..._MIN_DECISIONS`), reviewed by the promoter; waived only for an emergency narrowing (open decision 6) |
| `impact_reviewed` | the promoter confirmed the hash of the latest impact report, computed after the last directory sync |
| `owner_approval` | not needed if nobody gains; otherwise an owner approval of this version, and the approver is not a gainer and not the author |
| `four_eyes` | the promoter is a platform admin other than the author, any contributor since PROD and the deployer |
| `no_self_escalation` | the promoter is not a gainer |
| `justification` | the version was deployed with a valid justification, and the promoter gives one (BD-001) |

**Tables** (migration 0019, CF-001; 0018 is GP-011's topology counts):

- `config_versions`:
  - `id`, `domain`, `version` (sequence per domain);
  - `commit_sha`, `content_sha256`, `compiled` (jsonb), `compiled_sha256`, `schema_version`;
  - `status` (`draft`, `invalid`, `validated`, `in_test`, `in_prod`, `degraded`, `retired`);
  - `author_id`, `contributor_ids`, `deployed_by`, `promoted_by`, `promoted_at`, `restored_by`;
  - `justification`, `wider`, `narrower`, `emergency`, `restore_previous`.

  The content columns are insert-only (trigger), and status changes follow a state machine (trigger).
- `config_checks`: version, check, status, failures (paths and case ids).
- `access_test_runs`: version, environment (`TEST`, `PROD` load, `CI`), suite hash, counts, failed case ids.
- `config_shadow_evaluations`: version, PROD version, window, counts, breakdown.
- `access_impacts`: version, against which version, the directory sync time, the report and its hash.
- `config_activations` (append-only): domain, version, from version, kind (`promote`, `rollback`, `baseline`, `upgrade`, `break_glass`), by whom, when.
- `config_loads`: process instance, domain, version, status, loaded at, last seen.
- `approvals`: gains the subject type `config_version` (owner approvals).
- `users`: gains `clearance`, `group_ids` and `groups_synced_at`, written from validated tokens like `roles` (RA-15), for the impact report.
- `tickets` and `action_runs`: gain `policy_version` at submission (approvals in flight).

**Roles and actions.** The new actions are `config.read`, `config.sync`, `config.deploy`, `config.test_run`, `config.simulate`, `config.approve_owner`, `config.promote`, `config.rollback`, `config.mark_degraded` and `config.evidence_read`. Their rules are **code** (G17); a document naming `config.*` is invalid.

- `platform_admin`: authors, syncs, deploys, promotes (another one) and rolls back.
- An `approver` in the owner team approves wider changes.
- `soc_lead`: reads versions, diffs and impact counts, and marks a version degraded.
- `auditor`: reads everything, including the evidence and point-in-time queries, and simulates.

The demo realm gets the group `ciso-office` with `sbrunner`, an approver with no team today.

**Audit events:**

- `config.versions_synced`, `config.validated`, `config.deployed_to_test`, `config.access_tests_run`, `config.impact_computed`;
- `config.owner_approved`, `config.promoted_to_prod`, `config.loaded`, `config.load_refused`, `config.degraded`, `config.rolled_back`;
- `config.baseline_activated`, `config.upgrade_proposed`, `config.break_glass`;
- `access.simulated`.

From deploy-test on, each one carries the justification. None is an activity entry: there is no work item (BD-001).

**Break-glass** (runbook section 9). `vs-config activate --domain rbac --version <n> --reason <text>` on the host with the database owner role re-activates an earlier version when no admin can sign in. It writes `config.break_glass` and a signed audit checkpoint at once, and the next sign-in of every platform admin and auditor shows a banner until a second admin acknowledges it.

### 6. Threats and answers

| ID | Threat | Answer | Residual |
| --- | --- | --- | --- |
| CF-T1 | An admin grants themselves business data, or more rights, through a version | G6 refuses business actions for `platform_admin`; G17 keeps the pipeline's own rights out of the document; G5: a gainer can neither promote nor owner-approve; the author cannot promote | none known |
| CF-T2 | Two admins collude | A wider change also needs an approver of the owner team (business side, named in deployment settings, not in the document); the impact report and evidence show every gainer; `policyVersion` is on every audit record | Collusion of three people across IT and the CISO office. Detective: auditors' monthly review of the evidence bundles (runbook) |
| CF-T3 | A malicious candidate hides a widening (`extends` chains, ordering, Unicode look-alikes, YAML tricks, a huge file) | Strict schema with enums only, a safe loader without anchors, aliases or tags, 256 KiB, unknown keys refused; review on the **compiled** diff, not the text; the impact report on people; shadow evaluation shows `newly_allowed` per role and action | none known |
| CF-T4 | The candidate rewrites the regression suite to fit | Removing a case is refused; a changed expectation needs owner approval and is listed in the gate; the guardrail suite is code | A wrong case added with the change. The owner reads the cases with the diff |
| CF-T5 | Rollback to a dangerous version (one that was replaced because it was too wide) | Rollback only from `degraded`, only to the immediately previous PROD version, only if that passes today's guardrails and the pinned cases, never past `restorePrevious: blocked`; anything else is a new version with four-eyes | A promoter who wrongly allows restore. The evidence shows the choice |
| CF-T6 | A version locks people out (narrowing too far), or an emergency narrowing waits a day | Shadow evaluation and the impact report show `newly_denied` and the losers before promotion; the pipeline's rights are code, so admins can always roll back; break-glass CLI; an emergency narrowing skips the shadow wait with a reason and a second admin | Up to one poll interval (5 s) with the wrong rules |
| CF-T7 | Someone with SQL as `app_rw` changes the active compiled value | The loader checks `compiled_sha256` against the hash in the audit record of its promotion (chained and checkpointed, ADR 0006); content columns are insert-only; an hourly sweep recompiles the PROD commit from git and compares | The shared `app_rw` login (LT-C5); a separate worker login is phase 2 there |
| CF-T8 | Processes run different versions | One activation row; each request reads one snapshot; per-process load reports; `policyVersion` on audit records shows which rule decided | At most 5 s skew per process |
| CF-T9 | The git history is forged or rewritten | Hashes at sync, checked again at deploy and promote (as for flows); the compiled value is what runs | KT-N7: the local mock trusts the author git records. GitLab with verified pushers or signed commits before production |
| CF-T10 | The simulation as an oracle (an admin learns about a ticket or a person) | Admins get counts only and no `ticketId`; a ticket probe needs the caller's own read under PROD (404 otherwise); every simulation is audited with its subject | Counts by type and classification are visible to admins, as source statistics are today |
| CF-T11 | A version turns off auditing or masking | Neither is configurable (G3, G10) | none known |
| CF-T12 | Escalation in the IdP (someone adds themselves to `soc-l2`) | Outside the document by design: the IdM's controls apply; KNOTS audits every role and team change it sees (`directory.roles_synced`, team sync); the impact report can be run for "directory changes since" | KNOTS sees IdP changes only at sign-in or refresh (RA-15) |
| CF-T13 | A change removes approval steps from requests already waiting | Decisions use the stricter of the requirement at submission and the current one | none known |
| CF-T14 | A release silently changes the bank's approved rules, or a new feature is opened by default | New actions arrive as a proposed version with normal four-eyes; denied until promoted; `vs-config check` before the deploy | A feature is unavailable until two people promote its rules (intended) |
| CF-T15 | An approval is replayed onto different content | Approvals bind to the version id and its compiled hash; a new commit is a new version without approvals | none known |

### 7. Later domains, one at a time

The same model and the same pipeline apply. Each domain brings its schema, guardrails, suite and owner approval:

| Domain | Contents | Owner approval | Guardrails, for example | Issue |
| --- | --- | --- | --- | --- |
| `detection` | routing and suppressions | SOC lead | a suppression never closes high or critical; reported mails are never auto-closed | CF-050 |
| `sla` | SLA policies, vulnerability SLA days | SOC lead | targets never zero | CF-051 |
| `compliance` | reporting regimes, control frameworks | the compliance officer | `validated: false` stays visible; deadlines are never removed | CF-052 |
| `connectors` | step providers, connector instances | — | secret references only, never secrets | CF-053 |
| `platform` | behaviour settings now in env | — | the env keeps the bounds | CF-054 |
| `response` | automation rule definitions, playbooks | SOC lead | blast-radius and risk ceilings in code | CF-055 |

## Consequences

- The admin configures RBAC, as the user asked, and every change has what a bank needs:
  - git history;
  - a reviewed diff of the compiled rules;
  - "what changes for whom";
  - a day of shadow evaluation on real decisions;
  - two people, and the CISO office for every gain;
  - a justification for every step;
  - activation proven in every process;
  - a bounded rollback;
  - an evidence bundle.

  Internal audit can answer "who could do what, when, and who decided that" for any date.
- The rules become readable by the people who own them. GP-009 becomes one line in `roles.yaml` with its reason next to it, instead of a constant in `engine.py`.
- The guardrails are written down as a closed list, in code, with tests. What is fixed and what is configurable is explicit, which is the opposite of security by obscurity.
- Every authorization costs one more pure evaluation while a candidate is in TEST, and every process polls one row. Both are negligible next to the database work of a request.
- A new action from a release is denied until two people promote its rules. Releases need a config migration and a readiness warning, and the demo reset must promote the upgrade.
- Developers change the vocabulary (actions, scopes, kinds, guardrails) in code, and banks change the rules in content. The `vibesoar_policy` tests keep testing the engine, and the suites test the rules.
- The policy package gains a schema, a compiler and a sweep. `make check` gains `config-test` and the equivalence job.

## Alternatives considered

- **Keep the rules in code, and let banks fork.** Rejected: every bank change becomes a release, and the rules stay invisible to the CISO office and internal audit. That is what the user does not want.
- **Rows in the database edited through an admin page, with no git.** Rejected for the same reasons as for flows (ADR 0011): banks expect controlled content with history, diffs and CI. A database edit also has no natural place for review before it takes effect.
- **A general policy language (OPA/Rego, Cedar).** Rejected for now:
  - it needs a second implementation of the SQL half (`reader_scope`), or the lists would scan everything;
  - it brings a new runtime dependency (NFR-10);
  - it lets a document express logic, where today's engine is tested code, so the guardrails would have to be proven over arbitrary programs.

  A declarative document compiled into the existing engine keeps the 232 tests meaningful. Open decision 3.
- **Configure the platform changes of `platform_changes.py` one by one** (propose, decide, apply). Rejected: a change at a time cannot be diffed against a whole policy, has no shadow or impact view, and cannot be rolled back as a set. That module is superseded for every domain this ADR covers.
- **Fall back to the shipped baseline when the active version cannot load.** Rejected: it would silently undo a narrowing that was made for security. The system fails closed (G16), and break-glass is explicit and audited.
- **Automatic rollback when a load fails.** Rejected, as for flows: a person decides with one click, and the decision is audited.

## Open decisions for the user

Each has a recommendation, which the backlog uses as its default (`docs/history/config/CONFIG_BACKLOG.md`, decisions C1 to C14).

**Answered on 2026-11-02.** The user accepted every recommendation below as it stands. The answers are C1 to C14 of `docs/history/config/CONFIG_BACKLOG.md`, section 1:

| # | Decision | Answer |
| --- | --- | --- |
| 1 (C1) | Who approves an RBAC change | A second `platform_admin` always; for any gain also an `approver` of the owner team (`VIBESOAR_CONFIG_OWNER_GROUP`, demo `ciso-office` with `sbrunner`) who gains nothing |
| 2 (C2) | How admins author | Git plus sync first; then the matrix editor (CF-031), on in the demo |
| 3 (C3) | Policy language | Our own declarative YAML, compiled into `vibesoar_policy` |
| 4 (C4) | Custom roles | Not in version 1 |
| 5 (C5) | Business data for `platform_admin` by configuration | Never; only the per-ticket `reveal:ticket:<id>` grant |
| 6 (C6) | Shadow evaluation | At least 24 h and 1000 decisions; an emergency narrowing skips the wait |
| 7 (C7) | Justification (was: change work item) | Required at deploy-test and promotion: plain text, 20 to 2000 characters; no work item (amended 2026-11-03, BD-001) |
| 8 (C8) | Domains after RBAC | `detection`, `sla`, `compliance`, `connectors`, `platform`, `response` |
| 9 (C9) | Team tag catalog | Stays operational data |
| 10 (C10) | Where the content lives | The flows repository, folder `config/<domain>/` |
| 11 (C11) | "What can I do?" | Later |
| 12 (C12) | Team membership | From the IdP only; `group_members` becomes a cache, the seed writes no membership the realm lacks |
| 13 (C13) | Point-in-time reconstruction | Yes (CF-024) |
| 14 (C14) | The first real change | Demo version 2: `needToKnow.hr.grantedToTeams: [insider-risk]` |

1. **Who approves an RBAC change?** Recommendation: always a second platform admin (not the author, a contributor or the deployer). In addition, when the impact report shows anyone gaining, an `approver` of the owner team `ciso-office` (deployment setting `VIBESOAR_CONFIG_OWNER_GROUP`), who is not a gainer. A change that only narrows needs the second admin alone.
2. **How do admins author?** Recommendation: git plus sync first, as for flows (CF-020). Then a matrix editor in the UI (role × action × ticket type) that writes the commit as the signed-in admin through a `ContentRepository` writer (CF-031). It is on in the demo; with GitLab it opens a merge request instead of committing.
3. **Policy language.** Recommendation: our own declarative YAML, compiled into today's engine. Revisit Cedar if banks need conditions the vocabulary cannot express.
4. **Custom roles** (for example "fraud analyst"). Recommendation: not in version 1. Later, a custom role derived from one of the four kinds (`business`, `auditor`, `admin`, `portal`), never above its kind's ceilings, eligible through the IdP like the others.
5. **Business data for `platform_admin` by configuration.** Recommendation: never by configuration. Only the existing per-ticket `reveal:ticket:<id>` grant, which still needs its own four-eyes flow (open finding of the policy README).
6. **Shadow evaluation before promotion.** Recommendation: at least 24 h and 1000 decisions. An **emergency narrowing** (only losses, a reason, a second admin) skips the wait, so a revocation after an incident is minutes, not a day.
7. **A change work item for every promotion.** Recommendation: yes. An `SVC-REQ` is named at deploy-test, and each step after that is a system note on it. This gives the activity entry the definition of done asks for, and ties the change to change management. **Amended 2026-11-03 (BD-001):** change management is external to KNOTS, and a platform admin reads no work item; the field is a mandatory justification instead, and each step is one audit record without an activity entry.
8. **Which domains next, in which order.** Recommendation: `detection` (suppressions can hide signals), then `sla`, `compliance`, `connectors`, `platform`, and `response`.
9. **The team tag catalog.** Recommendation: it stays operational data (SOC leads, audited). It is low risk and changes often.
10. **Where the content lives.** Recommendation: the same repository as flows, folder `config/`, with its own domain permissions in the API.
11. **"What can I do?" for every user** (a self-simulation of one's own access). Recommendation: later; useful, but not needed for the controls.
12. **Team membership from the IdP only.** Recommendation: yes. `group_members` becomes a cache written from validated tokens, and the seed stops writing memberships the realm does not have (`rkeller` in `malware-analysis`).
13. **Point-in-time access reconstruction for internal audit** ("who could read FW-REQ-31402 on a given day"). Recommendation: yes, in the evidence issue (CF-024). It needs the directory history KNOTS records today.
14. **The first real change through the pipeline: HR need-to-know for `insider-risk`.** This changes behaviour: `pfrei` would see `uebaHr` unmasked. Recommendation: yes, as demo version 2. It is a gain, so it shows every control.
