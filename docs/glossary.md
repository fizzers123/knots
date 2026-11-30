# KNOTS glossary

KNOTS uses these terms in the UI, the docs and the i18n catalog, and only these. Each entry gives the meaning, the name in the code and an example from the demo bank. The source is section 2 of `docs/history/knots/KNOTS_BACKLOG.md`. Where the two disagree, the backlog wins.

**Readers.** Security staff use the **Term** and **Meaning** columns. Developers use the **Code name** column: the code keeps the names of the first build (`Ticket`, `AssignmentGroup`, `vibesoar_*`), see `docs/adr/0010-knots-rebrand-of-the-product-surface.md`.

**Demo bank.** Every example is fictional: Example Privatbank AG, Zurich, with a subsidiary in the EU. People, hosts, services and domains are invented. IP addresses come from documentation ranges, and domains end in `.example`. Examples marked "for example" show the form; the demo seed (KN-012, KN-030) sets the actual records.

## Work items

| Term                | Meaning                                                                                                                    | Code name                                         | Example                                                                                            |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| **Work item**       | Anything KNOTS tracks, with an ID, owner, state and activity. The umbrella term in the UI                                  | `Ticket`                                          | `SEC-INC-48213`, `FW-REQ-31402` and `ACC-REV-48100` are all work items                             |
| **Case**            | A security investigation: an incident, a threat hunt or a problem                                                          | ticket types `incident`, `threat_hunt`, `problem` | `SEC-INC-48213`: malware contained on `LAPTOP-ZH-0412`                                             |
| **Request**         | Something someone asks for and someone else approves: access, a firewall rule, a service, a joiner, mover or leaver        | `FW-*`, `ACC-*`, `SVC-REQ`                        | `FW-REQ-31402`: the 2022 request that created firewall rule #88                                    |
| **Task**            | Remediation and follow-up work: a vulnerability, a finding or an exception                                                 | `SEC-VUL`, `SEC-FND`, `SEC-EXC`                   | `SEC-VUL-48236`: update 7-Zip to 24.09 on the Zurich clients (CVE-2025-0411)                       |
| **Review**          | A recurring check that access or rules are still needed: an access review or a rule recertification                        | `ACC-REV`, `FW-RCT`                               | `ACC-REV-48100`: Q4 2026 access review of `GG-FS-ZH01-Finance-RW`                                  |
| **Security report** | A report by any employee ("I think I clicked a phishing link"). Triage turns it into a case or closes it                   | new type `security_report`, `SEC-RPT`             | Jana Meier (Finance) reports a mail with an invoice ZIP; triage converts it into an incident       |
| **Advisory**        | Threat intelligence from outside: BACS, FS-ISAC-style sector feeds, vendors. Leads to hunts and vulnerabilities            | new type `threat_advisory`, `SEC-ADV`             | A BACS-style warning about a VPN appliance vulnerability, which creates a hunt and a vulnerability |
| **Finding**         | A finding from internal audit, an external audit, a penetration test or the regulator, with a remediation due date         | new type `finding`, `SEC-FND`                     | Internal audit: "PAM sessions not reviewed within 30 days"                                         |
| **Exception**       | A time-limited risk acceptance, for example for a legacy system that cannot be patched. At most 12 months, then it expires | new type `security_exception`, `SEC-EXC`          | A legacy Windows server of the Payments Hub service in TEST, accepted until 2027-03                |

### ID prefixes

A work item ID is `<DOMAIN>-<TYPE>-<number>` (`docs/adr/0009-ticket-id-prefix-scheme.md`). All types share one number sequence, so a number is unique across types. The prefix never changes once a work item exists.

| Prefix    | Type (code)            | UI group        | Workflow states                                                     |
| --------- | ---------------------- | --------------- | ------------------------------------------------------------------- |
| `SEC-INC` | `incident`             | Case            | new, in progress, contained, eradication, recovery, resolved        |
| `SEC-HUN` | `threat_hunt`          | Case            | open, in progress, resolved, closed                                 |
| `SEC-PRB` | `problem`              | Case            | open, in progress, resolved, closed                                 |
| `SEC-RPT` | `security_report`      | Security report | new, triage, converted, closed                                      |
| `SEC-ADV` | `threat_advisory`      | Advisory        | open, assessing, applicable, not applicable, closed                 |
| `SEC-VUL` | `vulnerability`        | Task            | open, in progress, resolved, closed                                 |
| `SEC-FND` | `finding`              | Task            | open, remediation, risk accepted, verified, closed                  |
| `SEC-EXC` | `security_exception`   | Task            | requested, assessing, approved, rejected, active, expired, revoked  |
| `FW-CHG`  | `firewall_change`      | Request         | open, waiting for approval, approved, rejected, implemented, closed |
| `FW-REQ`  | `firewall_request`     | Request         | as `FW-CHG`                                                         |
| `FW-RCT`  | `rule_recertification` | Review          | as `FW-CHG`                                                         |
| `ACC-REQ` | `access_request`       | Request         | as `FW-CHG`                                                         |
| `ACC-JNR` | `joiner`               | Request         | as `FW-CHG`                                                         |
| `ACC-MVR` | `mover`                | Request         | as `FW-CHG`                                                         |
| `ACC-LVR` | `leaver`               | Request         | as `FW-CHG`                                                         |
| `ACC-REV` | `access_review`        | Review          | as `FW-CHG`                                                         |
| `SVC-REQ` | `service_request`      | Request         | as `FW-CHG`                                                         |

`SEC-RPT`, `SEC-ADV`, `SEC-FND` and `SEC-EXC` are new in KNOTS. Their workflows are set in the contracts by KN-002.

## Signals and integrations

| Term             | Meaning                                                                                                                                                                                      | Code name                           | Example                                                                                          |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------- | ------------------------------------------------------------------------------------------------ |
| **Signal**       | One item from a source (an alert, an event, a reported mail) before it becomes or joins a case                                                                                               | new `Signal`                        | The Defender alert for the credential stealer on `LAPTOP-ZH-0412`, which became `SEC-INC-48213`  |
| **Disposition**  | What happened to a signal: new, correlated (joined a work item), suppressed, or false positive. Nothing is dropped silently                                                                  | `Signal.disposition`                | A second phishing report of the same campaign is correlated into the existing case               |
| **Source**       | A connected product that delivers signals                                                                                                                                                    | connector with the `detect` step    | Microsoft Sentinel, Defender XDR, FortiAnalyzer, the "Report phishing" mailbox, the staff portal |
| **Lag**          | The time between a signal being observed at the source and received by KNOTS. A growing lag shows a source problem                                                                           | `getSourceStats`                    | FortiAnalyzer signals arriving 20 minutes late after a collector outage                          |
| **Connector**    | The technical integration with a product, for signals, context or actions                                                                                                                    | `connector`                         | The Defender connector reads alerts and isolates devices                                         |
| **Action**       | One step on an integrated product                                                                                                                                                            | `ActionDefinition` / `ActionRun`    | Isolate `LAPTOP-ZH-0412` in Defender, block `203.0.113.47` on the FortiGate                      |
| **Risk class**   | How dangerous an action is: low, medium, high or critical. It decides the approvals                                                                                                          | `ActionDefinition.riskClass`        | Blocking an IP is medium, isolating a server is high                                             |
| **Dry run**      | A preview of an action or playbook that shows every target and change without doing anything                                                                                                 | `supportsDryRun`, playbook dry run  | The dry run of the credential-stealer playbook lists one device to isolate and one IP to block   |
| **Blast radius** | The upper limit of targets one run may touch without an extra approval                                                                                                                       | `ActionDefinition.blastRadiusLimit` | At most 5 devices isolated per run without approval                                              |
| **Playbook**     | A response procedure on a case, run by analysts with approvals: isolate a device, block an IP, purge a mail. Every step is an action with policy, dry run, four-eyes and blast-radius limits | `Playbook` (VS-022, YAML)           | "Credential stealer response" on `SEC-INC-48213`; "Phishing purge"; "IOC block"                  |
| **Automation**   | A rule "when this happens, run that response playbook", which can be switched on and off. Enabling one with actions of risk medium or higher needs four-eyes                                 | new `AutomationRule`                | Phishing purge for every confirmed report from the "Report phishing" mailbox                     |

## KNOTS Simple and decision flows

Every capability ships a simple version, usable on day one; its decision logic is a **decision flow** that each bank can change (`docs/adr/0016-knots-simple-capabilities-and-decision-flows.md`). Where a connected product does a step, the UI names the product instead.

| Term | Meaning | Code name | Example |
| --- | --- | --- | --- |
| **KNOTS Simple <capability>** | The step provider `builtin` of a capability: KNOTS Simple Detection, Simple Orchestration, Simple Firewall Rule Management, Simple Identity Governance, Simple UEBA, Simple Sandbox. Tracking is always KNOTS. Formerly "built in" or "lite" | `builtin`, `SIMPLE_NAMES` | KNOTS Simple UEBA scores jmeier 14 of 100 (formerly "UEBA lite") |
| **Decision flow** | A flow that makes one decision of a capability: it reads the input KNOTS builds and read-only lookups, and emits a typed record (score, assessment, verdict, detection). Same life cycle as every flow | `Flow` with `decisionPoint`, stages `detect`, `score`, `assess`, `triage` | `flows/simple-sample-score`, the template of the KNOTS Simple flows; since NB-060 the Decide notebook `capabilities/ueba/decide-sample-score.ipynb` |
| **Decision point** | One decision a capability delegates to a decision flow; at most one flow decides it in PROD | `DecisionPoint` | `firewall_change_risk`: the risk of a firewall change |
| **Decision** | The result of one request, with the flow version that produced it ("Scored by KNOTS Simple UEBA, flow simple-ueba v3") or the reason the KNOTS default decided | `Decision`, `DecisionRef` | Assessment pending, then "risk high, wider than the request" |
| **KNOTS default** | The built-in Python decision a capability falls back to without a promoted flow or when its run fails; where that would be unsafe, the answer is "unknown", risk high | `FallbackMode`, `DecisionSpec.default` | A firewall change without a promoted risk flow is assessed "unknown, risk high" |
| **Finding** | One reason in an assessment or verdict: a catalog kind and message, never free text from a flow | `Finding.kind`, `messageKey` | `wider_than_request`: rule #88 allows 412 clients, the request named Finance |

## Data flow

The data flow is the path of a signal before it reaches an analyst. Each step is a **flow**, a Jupyter notebook written by a platform admin, versioned in git and promoted from TEST to PROD (`docs/adr/0011-jupyter-notebook-flows-for-the-data-flow.md`). Flows never act on a product or a work item; that is what response playbooks do.

```
Source  →  ingest  →  normalise  →  enrich  →  correlate  →  route  →  work item in a team's queue
           (one flow per stage, usually per source)
```

| Term                    | Meaning                                                                                                                                                                                                       | Code name                                          | Example                                                                                                         |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| **Flow**                | A Jupyter notebook for one step of the data flow: ingest a source, normalise it into signals, enrich, correlate or route. Platform admins write flows and promote them; each has a test covering all its code | new `Flow`                                         | "Normalise Defender XDR alerts" turns raw Defender alerts into signals                                          |
| **Stage**               | The step a flow belongs to: ingest, normalise, enrich, correlate or route (data flow), or detect, score, assess or triage (decision flow)                                                                                                                    | `Flow.stage`                                       | "Enrich hosts from the CMDB" is at the enrich stage                                                             |
| **Flow test**           | The pytest file attached to every flow (`flows/<name>/test_flow.py`; for a notebook, `capabilities/<capability>/tests/test_<stem>.py`). It runs the notebook on synthetic data and must cover every line of it                                                                  | `test_flow.py`                                     | The test of the Defender flow feeds three synthetic alerts, one of them malformed                               |
| **Coverage**            | The share of a flow's code lines that its test ran. A version is promoted to PROD only at 100% with all tests passing                                                                                         | `FlowVersion.testReport`                           | Commit `3f9c2e1` reaches 100%; the next commit adds a branch without a test, reaches 92% and cannot be promoted |
| **Flow repository**     | The git repository that holds every flow's notebook and test. KNOTS reads it and registers each new commit as a flow version. A local repository in the demo; GitLab can replace it later                     | `FlowRepository`                                   | The demo content repository `var/flows-repo` with `capabilities/` (before NB-060, `flows/`)                                                               |
| **Flow version**        | One commit of a flow, with its branch and the SHA-256 of its notebook and of its test. Status draft, tested, in TEST, in PROD or retired                                                                      | `FlowVersion` (`commitSha`, `branch`, `status`)    | Commit `3f9c2e1` of the Defender flow on `main`, written by `admin1`                                            |
| **TEST / PROD (flows)** | The two environments of the KNOTS pipeline. TEST runs a flow version on synthetic batches only; PROD runs on the real signals. Not the DEV, TEST and PROD of a service instance                               | `FlowVersion.environment` (`none`, `TEST`, `PROD`) | The new Defender flow runs in TEST while the previous one still runs in PROD                                    |
| **Deploy to TEST**      | Putting a flow version on the TEST pipeline. Any platform admin may do it                                                                                                                                     | deploy route                                       | `admin1` deploys commit `3f9c2e1` to TEST                                                                       |
| **Promotion**           | Moving a flow version from TEST to PROD. Done by another platform admin, never the commit's author, and only with a passing test report at 100% coverage. PROD runs only the promoted version                 | `promotedBy`, `promotedAt`                         | `admin2` promotes commit `3f9c2e1` to PROD; the previous PROD version is retired                                |
| **Flow run**            | One execution of a flow on an input batch. Admins see only its counts, timings and errors, never the records                                                                                                  | `FlowRun`                                          | 412 alerts in, 409 signals out, 3 rejected, 2.1 s                                                               |
| **Rejected record**     | A record a flow emits that breaks the contract schema. It is counted and never stored                                                                                                                         | `FlowRun.rejectedCount`                            | A Defender alert without a device ID                                                                            |

## Live demo, content tests and tags

The demo runs like production: simulated products serve one coherent world over HTTP, the real flows ingest from them, and test automation works the cases through the UI (`docs/adr/0014-mock-world-over-http-and-the-live-demo.md`). Flows and automations are tested for their effects at four levels: unit test, scenario test, shadow run and canary (`docs/adr/0015-continuous-testing-of-flows-and-automations.md`).

| Term | Meaning | Code name | Example |
| --- | --- | --- | --- |
| **Mock world** | The simulated products of Example Privatbank AG, served over HTTP in the shape of the vendor APIs | `mock-world` service, `apps/mockworld` | Defender XDR alerts, FortiGate policies and the ServiceNow CMDB of the demo bank |
| **Story** | One demo incident as data, planted across every product of the mock world that would really see it | `packages/demo-stories`, `storyKey` | The `LAPTOP-ZH-0412` story plants the phishing mail, the Defender alert, the proxy logs to `203.0.113.47` and the 7-Zip vulnerability |
| **Operator** | A Playwright script that works work items through the UI as a demo person | `e2e/operators/` | The `rkeller` operator contains `SEC-INC-48213`; `msteiner` approves the firewall request |
| **Migrated history** | Closed work items imported from the previous ticket system, labelled as such. Their timestamps are kept, never faked | system tag `migrated-history` | `FW-REQ-31402` from 2022 |
| **Scenario test** | An effect test of a flow or automation: raw product events in, expected signals, work item, context sections and automation runs out, in an isolated TEST tenant | `FlowScenario`, `ScenarioRun` | "Credential stealer on a client" expects an incident of priority high for SOC L2 with endpoint and network sections |
| **TEST tenant** | A separate, short-lived copy of the mock world for one scenario run. Nothing it produces reaches PROD | mock-world admin API | Created for a scenario run of commit `a94a8fe`, discarded after it |
| **Shadow run** | A candidate version runs on live PROD batches without effects and is compared record by record with the PROD version: same, changed, new, missing, and the names of changed fields | `ShadowRun` | Version 3 of the Defender flow on 3 PROD batches: 52 same, 2 changed (`severity`) |
| **Canary** | A synthetic end-to-end check in PROD every 15 minutes and after every promotion, in a reserved namespace | `CanaryRun`, `canary-*.example`, `198.51.100.250`–`.254` | The Defender canary injects an alert for `device:canary-ws-01` and checks that a test item reached `knots-canary` |
| **Test item** | A work item tagged `testing`: a canary, a scenario run or a rehearsal. It counts in no SLA, metric, reporting duty, notification or analyst queue, and automations only dry-run on it | system tag `testing` | `SEC-INC-50300`, the Defender canary's work item, closed automatically |
| **Promotion gate** | Everything a flow version needs before PROD: unit test, a clean TEST run, every scenario passing for the commit, shadow runs of at least 3 batches the promoter reviewed, and four-eyes | `PromotionGate`, `promotion_allowed` | Version 3 is refused: scenario `credential-stealer` failed on `entityRefs` |
| **Degraded** | A version in PROD whose canary failed after promotion. It keeps running until a platform admin rolls back | `FlowVersion.status = degraded` | Version 2 of the Defender flow stopped producing signals after its promotion |
| **Rollback** | One click by any platform admin that returns PROD from a degraded version to the previous good version. No second person, because it goes back to what was approved before; audited | `rollbackFlow` | `admin1` rolls the Defender flow back from version 2 to version 1 |
| **Tag** | A label on a work item from the tag catalog, never free text. System tags are set by KNOTS only, team tags by whoever may update the work item | `Tag`, `Ticket.tags` | `third-party`, `regulator-visible`, `lessons-learned` |
| **System tag** | A tag only KNOTS sets or removes, never a person, not even an admin or SOC lead | `TagKind.system` | `testing`, `migrated-history` |
| **Team tag** | A tag from the catalog the SOC leads manage | `TagKind.team` | `phishing-campaign-2026-10` |

## People, teams and access

| Term               | Meaning                                                                                                                                                   | Code name                        | Example                                                                            |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------- | ---------------------------------------------------------------------------------- |
| **Team**           | People who work a queue together                                                                                                                          | `AssignmentGroup`                | SOC L1, SOC L2, Network Security, IAM, Insider Risk                                |
| **Topic** | What a team works on: Detection and response, Network and firewall, Identity, or Exposure. Set per team, never derived from its capability; the sidebar groups the team queues by it | `Topic`, `AssignmentGroup.topic`, `Queue.topic` | SOC L1 and Insider Risk: Detection and response; IT Service Desk: Identity; Vulnerability Management: Exposure |
| **Queue**          | A list of work items for a team or a person                                                                                                               | `Queue`                          | The SOC L1 queue, or the personal queue "Assigned to me"                           |
| **Requester**      | The person who raised a work item                                                                                                                         | `requesterId`                    | Jana Meier for her access request to the Finance share                             |
| **Assignee**       | The person working on a work item                                                                                                                         | `assigneeId`                     | R. Keller (SOC L2) on `SEC-INC-48213`                                              |
| **Approver**       | A person who decides an approval step. Never the requester (four-eyes)                                                                                    | approvals, `Approval.approverId` | M. Steiner (Network Security) approves a firewall request                          |
| **Watcher**        | A person who follows a work item without working on it                                                                                                    | new watchers                     | The CISO office follows a DORA-relevant incident                                   |
| **Involved**       | Being requester, assignee, creator, approver, watcher or mentioned on a work item. Involvement lets a person read it, still within the classification cap | `involved=me`                    | Jana Meier sees the security report she raised under My work › "Requested by me"   |
| **Four-eyes**      | A second, different person must approve. The author or requester never approves their own item                                                            | policy, `Approval`               | The admin who wrote a flow commit cannot promote it to PROD                        |
| **Line manager**   | The requester's manager, the first approval step of an access request                                                                                     | approval step                    | The head of Finance Zurich approves Jana Meier's access request                    |
| **SoD conflict**   | Segregation of duties: two entitlements one person must not hold together                                                                                 | SoD check in the portal          | Payment entry plus payment release                                                 |
| **JIT session**    | Just-in-time privileged access started inside a work item, with step-up MFA, through the PAM                                                              | `AccessSession`                  | A 1-hour CyberArk session on `FS-ZH01`, justified by `SEC-INC-48213`               |
| **Shift handover** | The SOC's notes at the end of a shift: open cases, watch items, decisions. The next shift acknowledges it                                                 | new `ShiftHandover`              | The night shift hands over the password spray against the VPN to the morning shift |

### Roles

| Role                 | Who                                                                                                                                                                           |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `employee`           | Every member of staff. Staff portal only, and the work items they raised or are named in                                                                                      |
| `analyst_l1`         | SOC first level: triage of signals and security reports                                                                                                                       |
| `analyst_l2`         | SOC second level: investigation and response                                                                                                                                  |
| `incident_responder` | Major incidents, containment actions                                                                                                                                          |
| `soc_lead`           | The SOC lead: automations and shift handovers. Reads flows and their run metrics                                                                                              |
| `approver`           | Approves requests and changes within their teams                                                                                                                              |
| `auditor`            | Reads everything their classification allows, changes nothing                                                                                                                 |
| `platform_admin`     | Runs the platform: sources, connectors, flows, health. Writes flows and deploys them to TEST; another admin promotes each version to PROD. Run metrics only, no business data |

## Navigation

| Term                | Meaning                                                                                                                                                                                                  | Code name                       | Example                                                                                      |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------- | -------------------------------------------------------------------------------------------- |
| **Sidebar**         | The one menu, the same order for everyone: Portal, My work, Compliance, the topics, Platform. A group appears only when the person has an entry in it. Groups fold, and the folded state is remembered   | `groupSidebar`, `Sidebar.tsx`   | R. Keller sees My work, Compliance, Detection and response, and the Portal folded at the end |
| **My work**         | The person's own queues, Approvals with its count, and Shift handovers                                                                                                                                   | `shell.nav.myWork`              | "Assigned to me", "Involving me", "Requested by me", "Watching"                              |
| **Owner review**    | The place in Compliance where the approvers and auditors of the access rules open them                                                                                                                   | `shell.nav.ownerReview`         | S. Brunner (CISO office): Compliance › Owner review › Access configuration                   |
| **Platform**        | The pages that run KNOTS: Pipeline, Topology, Access configuration, Tag catalog, then Bronze, Silver and Gold. Formerly "Admin"; the URLs still start with `/admin/`                                     | `shell.nav.platform`            | Platform → Flows → Defender XDR alerts                                                       |
| **Pipeline**        | The Platform page of the three layers: the backend, seals, retention and evidence. Its sidebar entry was "Layers", and the page is still headed "Layers"                                                 | `admin-layers`, `/admin/layers` | Platform → Pipeline: `defender-office` shipped and reconciled                                |
| **New ▾**           | The top bar button that creates a work item of a type the person may create                                                                                                                              | `NewMenu.tsx`                   | New ▾ → Incident                                                                             |
| **Command palette** | Ctrl K, ⌘K or `/`: finds work items, devices, firewall rules (`#`), people (`@`) and the pages of the person's sidebar (`>`). Only what the person may open. It never approves, runs or changes anything | `src/palette/`                  | `#88` searches the firewall rules; Shift+Enter opens a work item in the side peek            |
| **Side peek**       | A linked work item opened read only beside the page, without leaving it. Escape returns                                                                                                                  | `?peek=<id>`, `WorkItemLink`    | Rule #88 → `FW-REQ-31402` opens beside `SEC-INC-48213`                                       |
| **Window**          | A card with a title bar and the controls `_` (collapse) and `□` (open over the page). Only the three side windows of Home can be hidden (`×`)                                                            | `Window` (`src/ui/`)            | Home's "Recently opened"                                                                     |
| **Working as**      | The top bar's role switcher: activate a role for a time box, with a reason                                                                                                                               | `RoleSwitcher`                  | "Working as: SOC L2 · 6 h left ▾"                                                            |

## Staff portal

| Term               | Meaning                                                                                                                                             | Code name                                   | Example                                                                                           |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| **Staff portal**   | Where every employee reports a security issue, requests access or a firewall rule, and follows their own requests                                   | `portal` API module and web route           | "Report a security issue", "Request access", "Request a firewall rule", "My requests"             |
| **Catalog**        | A fixed list a portal field is chosen from. Only the justification and the report description are free text                                         | `listEntitlements`, port catalog, inventory | The entitlement "Finance share, read and write"; the service "HTTPS 443/TCP"                      |
| **Entitlement**    | A right that can be requested: a role in a service or a directory group                                                                             | catalog item                                | `GG-FS-ZH01-Finance-RW`                                                                           |
| **Justification**  | Why the requester needs something. Free text, rendered as sanitized markdown                                                                        | `justification`                             | "Month-end closing for the EU subsidiary from November"                                           |
| **Requester view** | What a requester sees of their own work item: its fields, the replies meant for them and the state changes, in plain language. Never internal notes | `ActivityEntry.visibility = requester`      | Jana Meier sees "We are looking into it" and "Closed: the mail was phishing and has been removed" |
| **Internal note**  | A comment only the working teams see                                                                                                                | `ActivityEntry.visibility = internal`       | The SOC's analysis of the mail headers                                                            |

## Inventory

KNOTS does not own the inventory. A ServiceNow-style CMDB is the source of truth, connected through the mock connector `servicenow-cmdb` and synced into the entity graph (`docs/adr/0013-inventory-model-and-signal-store.md`).

```
Service AA-1042  "Finance File Services"    criticality tier1, owner: the service owner
 ├─ Service instance AT-2107  DEV
 ├─ Service instance AT-2108  TEST
 └─ Service instance AT-2109  PROD
      └─ Host FS-ZH01                     (one host belongs to exactly one service instance)
```

The IDs above are for example only.

| Term                 | Meaning                                                                                                                                                | Code name                                                             | Example                                                                            |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| **Service**          | An application of the bank as the CMDB knows it, with a service owner, a criticality, a data classification and a business unit. ID `AA-` and 4 digits | entity kind `service`, `Service`                                      | `AA-1042` Finance File Services, criticality tier 1, for example                   |
| **Service instance** | One environment of a service: DEV, TEST or PROD. ID `AT-` and 4 digits                                                                                 | entity kind `service_instance`, `ServiceInstance`, edge `instance_of` | `AT-2109`, the PROD instance of Finance File Services, for example                 |
| **Host**             | A machine (server, client, appliance) that belongs to exactly one service instance                                                                     | entity kind `device`, attribute `serviceInstanceId`, edge `runs_on`   | `FS-ZH01` in Finance File Services PROD; `LAPTOP-ZH-0412` in the workplace service |
| **Environment**      | DEV, TEST or PROD. Shown as a badge next to every host                                                                                                 | `ServiceInstance.environment`                                         | A vulnerability on PROD tier 0 is due in 7 days, on DEV in 90 days                 |
| **Criticality**      | How important a service is to the bank, from tier 0 (most critical) to tier 3                                                                          | `Service.criticality` (`tier0` to `tier3`)                            | The e-banking portal is tier 0                                                     |
| **Service owner**    | The person responsible for a service, shown next to every affected host                                                                                | edge `owned_by`, `Service.ownerId`                                    | R. Huber, for example, for Finance File Services                                   |
| **Affected hosts**   | The panel on a work item that lists each host with its service instance, service and service owner                                                     | `getTicketServices`, `getHostContext`                                 | `SEC-INC-48213` lists `LAPTOP-ZH-0412`; rule #88 lists `FS-ZH01`                   |

A **service** is not an **application** in the entity graph. Entity kind `application` stays the installed software found on hosts (7-Zip 24.07); `service` is the bank's managed business application.

## Records and compliance

| Term                     | Meaning                                                                                 | Code name              | Example                                                                                   |
| ------------------------ | --------------------------------------------------------------------------------------- | ---------------------- | ----------------------------------------------------------------------------------------- |
| **Activity**             | The feed of a work item: comments plus one system note for every action                 | `ActivityEntry`        | "Defender isolated `LAPTOP-ZH-0412`" as a system note on `SEC-INC-48213`                  |
| **Provenance**           | Which request created a firewall rule or permission, with owner, reason and approvals   | `Provenance`           | Rule #88 links to `FW-REQ-31402`                                                          |
| **Classification**       | How confidential a work item is: internal, confidential or CID. It caps who may read it | `classification`       | The client-list export case is CID                                                        |
| **CID**                  | Client identifying data. Masked without need to know, never in logs or notifications    | `classification = cid` | A client's name in a misdirected statement is masked for SOC L1                           |
| **Evidence**             | A stored, tamper-evident record that supports a decision or a control                   | evidence links         | A flow version's test report, stored with its commit and the SHA-256 of notebook and test |
| **Reporting obligation** | A duty to report a case to an authority, with deadline clocks                           | `ReportingObligation`  | FINMA assessment of `SEC-INC-48213`; DORA initial report for the e-banking DDoS           |
| **Audit trail**          | The append-only, hash-chained log of every change and every read of sensitive data      | `vibesoar_audit`       | `vs-audit verify` checks the chain                                                        |

## Configuration as versioned content

The rules a bank tunes, RBAC first, are versioned documents with the life cycle of flows: sync, validation, TEST with a change work item, shadow evaluation, owner approval, four-eyes promotion and a bounded rollback (`docs/adr/0017-configuration-as-versioned-content-rbac-first.md`). The documents hold rules, never people: who holds a role or sits in a team stays in the IdP.

| Term | Meaning | Code name | Example |
| --- | --- | --- | --- |
| **Domain** | One area of configuration, as a folder of documents in the content repository | `ConfigDomainId`, `config/<domain>/` | `config/rbac/` with `roles.yaml`, `approvals.yaml`, `activation.yaml` and `attributes.yaml` |
| **Configuration version** | A commit that changes a domain, with its compiled value and hash, its status (`draft`, `invalid`, `validated`, `in_test`, `in_prod`, `degraded` or `retired`) and its checks | `ConfigVersion`, `config_versions` | RBAC version 1 is the shipped baseline; version 2 gives `insider-risk` the HR need-to-know |
| **Guardrail** | A rule in code that no document can switch off (G1 to G17) | `vibesoar_policy.config.guardrails` | G6: `platform_admin` never reads business data, whatever a document says |
| **Shadow evaluation** | The candidate decides every PROD authorization next to PROD. Only counts are kept: same, newly allowed, newly denied | `ShadowEvaluation`, `config_shadow_evaluations` | Version 2 over 25 hours: 1814 same, 12 newly allowed, 0 newly denied |
| **Impact report** | What changes for whom: the structural diff of the compiled rules, the gainers and losers, and the read count changes | `AccessImpact` | Version 2: `pfrei` gains the HR need-to-know, nobody loses |
| **Simulation** | What one person would see and do under a version, next to PROD. Audited | `simulateAccess`, `AccessSimulation` | The CISO office checks what `pfrei` reads under version 2 |
| **Access suite** | The bank's named access cases, in content, next to the guardrail suite in code. A case is never removed; a pinned case also guards rollbacks | `AccessCase`, `config/<domain>/tests/*.yaml` | `l1-reads-any-fw-request`: SOC L1 reads every firewall request (GP-009) |
| **Owner approval** | The approval of a wider version by an approver of the owner team, who is not the author and gains nothing | `approveConfigVersionOwner`, `VIBESOAR_CONFIG_OWNER_GROUP` | `sbrunner` of `ciso-office` approves version 2 |
| **Justification** | Why a step of a versioned-content life cycle is taken: mandatory plain text (20 to 2000 characters) at deploy-test and promotion of a version, a reprocess request and a backend activation. It replaced the change work item (BD-001): change management is outside KNOTS, and no work item is read or noted | `justification`, `Justification`, `justification_missing` | "Insider Risk needs HR need-to-know for its cases (C14), bank change CHG-48290." |
| **Activation** | The switch: one append-only row per version brought into PROD, so the rules in force at any time are one query | `ConfigActivation`, `config_activations`, `getConfigAsOf` | Version 2 activated by `admin2`, kind `promote` |
| **Policy version** | The RBAC version that decided, on every audit record | `policyVersion` | `code` while the rules are the code tables; then the active version |

## Connectors and actions as versioned content

How KNOTS calls a product (Defender XDR, FortiGate, Entra ID, ...) is content with the life cycle of flows and configuration: sync, validation, TEST with a change work item, generated checks and scenarios in a TEST tenant, a shadow on real traffic, owner approval for action changes, four-eyes promotion, a bounded rollback and an emergency stop (`docs/adr/0018-connectors-and-actions-as-versioned-content.md`). What an action may do, the credentials and where KNOTS may connect stay code.

| Term | Meaning | Code name | Example |
| --- | --- | --- | --- |
| **Connector definition** | The content that says how one product is called: manifest, auth scheme and slot, named requests, mappings, actions, queries, limits, optional scripts, tests and scenarios | `connectors/<id>/connector.yaml` | `connectors/defender-xdr/` reads `GET …/alerts_v2` with next-link paging; since NB-060 the base of the Bronze notebook `detection/bronze-defender-xdr` and the rollback `content` |
| **Connector version** | A commit that changes a definition, with its compiled definition and hash, its script hashes, what it changes against PROD and its status (`draft`, `invalid`, `validated`, `in_test`, `in_prod`, `degraded` or `retired`) | `ConnectorVersion`, `connector_versions` | `defender-xdr` version 1 is the shipped baseline; version 2 reads the native Graph shape |
| **Action kind, query kind** | The contract of an action or query in code: params model, targets, risk floor, blast-radius ceiling, dry-run modes, write budget, result model. A definition implements a kind, never changes it | `vibesoar_connector_sdk.kinds`, `ActionKindContract` | `endpoint.isolate`: risk floor `high`, at most 5 devices |
| **Connector instance** | Where a product runs: base URL, tenant, secret references, enabled. Configuration, never content | CF-053, until then `vibesoar_worker.connectors.instances` | The mock world's `defender-xdr` in tenant `prod` |
| **Slot** | The name of a credential in a definition; the instance maps it to a secret reference, and the broker attaches the value. Content never sees it | `auth.slot` | `api-token`, shown as "api-token (mapped)" |
| **Named request** | One request a definition declares, with method, path template, effect (`read` or `write`), paging and response; the only thing content can ask the broker to send | `requests.<name>`, `RequestName` | `machines_by_name`, `machine_isolate` |
| **Broker** | The code that turns a named request into one HTTP call for one instance and enforces the guardrails CG1 to CG14 | `vibesoar_connector_sdk.broker` | Refuses a next link to another host (`egress_denied`) |
| **Script** | Sandboxed Python that implements one action by calling named requests, tested at 100 % line coverage | `actions/<action>.py`, `ConnectorImplementation.SCRIPT` | `endpoint.isolate` version 2: look the machine up by name, then isolate it |
| **Purity check** | A generated test proving in a TEST tenant that a read or a native dry run changes nothing | `ConnectorScenarioCheck.READ_PURITY` | The mock world's `POST /query/device` leaves the digest unchanged |
| **Target confinement** | A generated test proving that an action changes only objects among its targets | `ConnectorScenarioCheck.TARGET_CONFINEMENT` | Isolating `LAPTOP-ZH-0412` changes no other machine |
| **Read shadow, plan shadow** | A candidate's reads compared with PROD's by id (counts only: same, changed, new, missing); a candidate's rendered action requests compared with PROD's without sending them | `ConnectorShadowRun` | Three reviewed polls of `defender-xdr` version 2, all items the same |
| **Owner approval** | The approval of a version that changes an action, an effect, a risk class, a blast radius or a script, by an `approver` of the owner team who is not the author, a contributor or the deployer | `approveConnectorVersionOwner`, `vibesoar_policy.connectors.owner_approval_required` | `sbrunner` of `ciso-office` approves `endpoint.isolate` version 2 |
| **Emergency stop** | Any platform admin or SOC lead stops every call to a connector's instance at once, with a reason and a banner; another person resumes it | `emergencyStopConnector`, `resumeConnector`, `connector_activations` kinds `stop` and `resume` | `pfrei` stops `defender-xdr`; `pfrei` cannot resume it, `admin1` can |
| **Golden wire log** | Every HTTP request of the remote suite (method, path, sorted query, header names, body hash), recorded for the code and the content implementation; equal byte for byte | `packages/connectors-mock/tests/remote/golden/` | The proof that the baseline definitions change nothing |


## Layers: Bronze, Silver and Gold

The flows and stores are structured as Bronze (what connectors fetched, raw), Silver (what KNOTS made of it) and Gold (what people work on and what KNOTS decided). The layer is derived from a flow's stage or a store's role, never authored; every flow still runs in the KNOTS sandbox, and an external backend only keeps a copy (`docs/adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md`, LAYERS L1 to L18).

| Term | Meaning | Code name | Example |
| --- | --- | --- | --- |
| **Layer** | Bronze, Silver or Gold, derived from a flow's stage or a store's role (ADR 0019 section 1). `ingest` is retired for new flows and shown as Silver | `FlowLayer`, `STAGE_LAYERS`, `Flow.layer` | `defender-xdr` is "Silver · normalise"; `simple-ueba` is "Gold · score" |
| **Bronze item** | One `ConnectorEvent` as the connector produced it and the intake committed it, with its outcome and the versions that produced and read it | `bronze_events`, `BronzeItemMeta` | The Defender alert of `LAPTOP-ZH-0412`, outcome `emitted` by `defender-xdr-normalise` v1 |
| **Evidence copy** | The Bronze item of a signal linked to a work item, kept as long as the work item | `bronze_evidence`, `bronze_purge()` | The raw alert behind `SEC-INC-48213`, kept after the 14 days |
| **Seal** | Per source and hour, the count and a root hash of the Bronze items, written as an audit record | `bronze_seals`, `bronze.sealed` | `defender-xdr`, 08:00 to 09:00: 516 items, one root hash |
| **Source ceiling** | The highest classification a source can deliver; the classification of its Bronze items, never lowered | `vibesoar_layers.ceilings` | `dlp-gateway` and `report-phishing`: `cid`; `defender-xdr`: `confidential` |
| **Raw view** | An audited, masked read of one linked Bronze item by `incident_responder` or `analyst_l2` | `getSignalRaw`, `vibesoar_policy.layers.raw_read_allowed`, `bronze.raw_viewed` | `rkeller` opens the raw alert of a signal of `SEC-INC-48213`; the user's UPN is masked |
| **Recorded shadow** | A shadow run whose batches come from Bronze instead of live polls (at most the last 7 days, at most 50 batches); counts toward the gate and is shown as recorded | `ShadowRunCreate.recorded`, `shadow_runs.recorded` | `defender-xdr` v2 replayed over the last 3 days: all items the same |
| **Reprocessing** | Bronze items the PROD version rejected, sent again through the intake with the current PROD version, after four-eyes | `requestFlowReprocess`, `reprocess_runs` | `admin1` requests, `sbrunner` approves; 1,990 late signals stored |
| **Layer backend** | Where the Bronze copy and Silver history are kept: `builtin` always, one external backend at most (storage only) | `LayerBackend`, `layer_backends` | `databricks` in Switzerland North, cap `confidential` |
| **Conformance suite** | The executable guarantees every backend must pass for its exact adapter version and configuration hash before activation | `vibesoar_layers.conformance`, `ConformanceReport` | Ten cases from `ship_idempotent` to `egress_only_instance` |
| **Shipping, reconciliation, gap** | The asynchronous copy to an external backend; the hourly comparison of its count and hash with the seal; an item purged locally before it was shipped | `layer_shipments`, `layers.reconciliation_mismatch`, `layers.gap_recorded` | Three `sentinel` items purged before shipping: one gap entry |
| **Tap** | Bronze recording inside a poll that does not go through the signal intake (VS-020 detection, KNOTS Simple Detection) | step `builtin:detection` | The Defender alert of the VS-020 poll, keyed by `provider:externalId` |

## Capabilities as data products

A capability is a data product: the Gold datasets KNOTS needs, and the Bronze, Silver and Gold notebooks that make them from the products, one folder per capability in the content repository (`docs/adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md`, `docs/history/notebooks/NOTEBOOKS_BACKLOG.md` ND1 to ND17). In this section **seal** is the per-item write of the broker; ADR 0019's hourly root hash above is the **hourly seal** (ND4).

| Term | Meaning | Code name | Example |
| --- | --- | --- | --- |
| **Capability folder** | `capabilities/<capability>/`, with `capability.yaml`, the notebooks, `tests/`, `scenarios/` and `fixtures/` | `CapabilityManifest`, `NotebookPath` | `capabilities/detection/` with `bronze-defender-endpoint.ipynb` and `gold.ipynb` |
| **Data contract** | The Gold datasets a capability needs, in code: record model, field classification, entity kinds, freshness target. A new field is a release | `vibesoar_contracts.capability_data`, `CapabilityContract`, `GoldDataset` | Detection: `alerts`, `detection_events`, `indicators`; `alerts` must be at most 5 minutes old |
| **Intake notebook, requests notebook** | `bronze-<source>.ipynb` (scheduled reads) and `bronze-<source>-requests.ipynb` (the query kinds KNOTS asks) | `NotebookKind.bronze_intake`, `NotebookKind.bronze_requests` | `bronze-defender-endpoint.ipynb` reads alerts every 5 s; its requests twin answers `device` and `device_timeline` |
| **Declared request** | A named request in `metadata.knots.requests`, in today's `connector.yaml` syntax; the only thing a notebook can ask the broker to send | `NotebookMeta.requests`, `DeclaredRequest` | `alerts`: `GET /alerts`, effect `read`, paging `next_link` |
| **Seal** | The broker's write of a fetched item with its hash into Bronze, before a notebook sees it (ND3, ND4) | `BronzeState.awaiting_outcome`, `BronzeStep` `intake`, `request` and `shadow`, `bronze_outcomes` | Every Defender for Endpoint alert of a tick is sealed before `knots.fetch` returns it |
| **Tick** | One call of a caller into an intake kernel (ND5) | `knots.tick()`, `KernelStatus.ticks` | The signal intake's poll every 5 s with its cursor as `since` |
| **Kernel host** | The worker process that holds a kernel's lease (ND6) | `kernel_leases`, `KernelStatus.holder` | `worker:knots-worker-1:12` holds `intake:defender-endpoint` |
| **Kernel call** | A request from another process to a kernel, through `kernel_calls` | `kernel_calls` | The API asks `requests:defender-endpoint` for the `device` query of `LAPTOP-ZH-0412` |
| **Capability switch** | `legacy` or `gold`, per capability; whether consumers read Gold (ND11). `legacy` is the rollback | `CapabilitySwitch`, `capability_switches` | Detection switched to `gold` by `admin2` on a passing equivalence run requested by `admin1` |
| **Request shadow** | A candidate requests notebook answering a sample of PROD's queries; compared by item id, never returned | `NotebookShadowKind.request` | `bronze-defender-endpoint-requests` v2 answers 3 reviewed calls with the same item ids as v1 |
| **Unaccounted item** | A sealed intake item without an outcome after 10 minutes | `bronze_outcomes`, `BronzeState.awaiting_outcome` | A sealed Sentinel incident the intake never decided on |
