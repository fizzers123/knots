# Impact report and simulation (`vibesoar_api.access_simulation`, CF-022)

"What changes for whom" and "what would this person see and do" for an RBAC version ([ADR 0017](../../../../../docs/adr/0017-configuration-as-versioned-content-rbac-first.md), section 3). The computations are pure and live in `vibesoar_policy.config.impact`; this module feeds them with the directory cache and with read counts taken in the database.

## The impact report

`compute_impact(session, ...)` is what the configuration life cycle (`vibesoar_api.config`, CF-020) computes its report with, when a version is deployed to TEST and again on `POST .../impact`. It is stored there with its SHA-256 (`access_impacts`), and the owner approver and the promoter confirm that hash.

- **The structural diff** of the compiled tables (role × action × ticket type, approval steps, activation, attributes), each line `wider`, `narrower` or `both` by the containment table of the scopes in code.
- **The people:** every active user of the directory cache (`users.roles`, `users.group_ids`, `users.clearance`, written from validated tokens only, C12) and every role set they can hold under either version. Per role set: the permissions gained and lost (action, ticket type and scope, or a need-to-know topic), and `readChanges`: the work items readable before and after, by ticket type and classification. A person is listed only with a change.
- **Totals:** people gaining and losing a permission, and the largest read change.
- **Gainers** (`vibesoar_policy.config.impact.gainers`) are the people who gain a permission **or** read more work items anywhere; nobody among them promotes or approves as owner (G5). `losers` likewise. The contract's `totals` count the permission changes only.

`impact_for(principal, report)` is the report as a caller reads it: a platform admin gets it **without read counts** (no `readChanges`, no `largestReadChange`, nobody listed for read counts alone; ADR 0017 section 5), with the same `reportSha256`. SOC leads, auditors and the owner team read it in full.

### How a read count is taken (`reads.py`)

The person becomes a synthetic principal (their user id, the role set, their IdP groups and clearance, no explicit grants). With the version as the active policy (`use_policy`) the transaction gets that principal's **row security** (`authz.apply_row_security`: clearance, and the `cid` items they read masked), the list scope `tickets.listing.reader_scope` narrows the rows, and the read policy decides each item (`tickets.service.scan_views`, requester view included). Items are counted by type and classification, `cid` split into masked and revealed (`cid.reveal`). The caller's own row security is saved before and restored after, so the request goes on as it was scoped.

A role set whose rule rows, per-type read rows and the portal types are equal in both versions reads alike, so it is counted once (`reads_alike`). Decisions are the pure policy, never `authz.authorize`: a simulated decision is no PROD authorization and never enters the shadow counts (CF-021). For the demo directory the whole report takes well under a second (`tests/access_simulation/test_impact.py`, budget 10 s).

## `POST /api/v1/config/rbac/simulations` (`simulateAccess`)

Input `AccessSimulationRequest`: `userId`, optional `roles` (a set the person can hold together under PROD or the other version: eligible and without a conflict; `employee` is added when they hold it, as it is always active; absent: every set they can activate), `version` (`candidate`, the version in TEST, which is the default; `prod`; or a version number with a compiled value) and an optional `ticketId`.

Output `AccessSimulation`: the person's eligible roles, the role sets they can activate, the conflicts and the step-up roles (under the other version), then for every ticket type PROD and the other version side by side with `differs`:

- the work items readable, by classification (`internal`, `confidential`, `cid` masked, `cid` revealed); with several role sets, the most any one of them reads;
- every work item action with its scope (a per-type read widens `ticket.read`; `portal.create` only for the portal types);
- the approval steps they could fill: the request and routed steps of that type, and the steps of every work item (action runs per risk class, JIT access, classification downgrades). A role fills a step only if it is one of the step's roles **and** holds the matching decide rule.

With `ticketId`, `ticketProbe` gives the decision and reason code of every work item action on that one item under both versions (allowed if one of the role sets allows it).

### Who may simulate (`rules.py`, code: G17)

| Caller | Whom | What |
| --- | --- | --- |
| `platform_admin` | anyone | counts only (`countsOnly: true`), never a probe |
| `auditor` | anyone | everything |
| an `approver` of the owner team (`VIBESOAR_CONFIG_OWNER_GROUP`) | anyone | everything |
| `soc_lead` | people of their teams (a KNOTS team both are in, by the IdP groups PROD maps) | everything |

Everyone else: 403 `no_rule` ("what can I do?" for every user is later, C11).

### Never an oracle (CF-T10)

- A probe is allowed only when the **caller** reads the item under PROD (this request's policy and row security); otherwise, and for every probe by a platform admin, the answer is 404, the same as for an item that does not exist.
- An unknown or inactive person and a person outside a SOC lead's teams both answer 404.
- Answers carry ids, role names, scopes, reason codes and counts: never a title, a field or a value of a work item, and never a work item id except the one the caller asked to probe.

### Audit

Every simulation answered writes **one** outbox event `access.simulated` (aggregate `user`, the person simulated; actor the caller), so one audit record and no activity entry (it changes nothing). The payload is what was asked, never the results: `subjectUserId`, `basis` (`platform_admin`, `auditor`, `owner_team`, `soc_lead`), `target`, `prodVersion`, `version`, `roles`, `probedTicketId` and `countsOnly`. Refusals write nothing, as in the rest of the configuration API.

### Refusals and limits

- 409 `no_prod_version`, `no_candidate` (nothing in TEST), `not_compiled` (a draft or invalid version), `roles_not_eligible`; 404 for an unknown version number; 422 for an invalid body.
- 429 above `VIBESOAR_ACCESS_SIMULATION_PER_MINUTE` simulations per caller and minute (default 20, at most 120).
- The person's explicit per-ticket grants are not directory facts, so they are not simulated; their teams are their IdP groups as KNOTS last saw them (a person who never signed in has none).
- The blast-radius step of action runs is not listed among the approval steps.

## Tests

- `packages/policy/tests/test_config_impact.py`: GP-009 removed (every person eligible for a SOC role loses `ticket.read` with scope `global` on the three firewall types, nobody gains), demo v2 (`pfrei` gains `need-to-know:hr`, nobody loses), read counts, the admin view, the simulation and the probe.
- `apps/api/tests/access_simulation/`: the read counts on a scratch database, the demo directory in under 10 s, an admin's simulation without ticket ids or titles, the 404 probe, one audit record per call, who may simulate, the refusals, and the caller's row security kept.
