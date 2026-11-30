# Platform → Connectors (`src/connectors/`, CN-030)

> **NB-070 (ADR 0021 section 8):** a connector is the Bronze notebooks of its source now. `/admin/connectors` redirects to Platform › Capabilities (`src/capabilities/`), and one connector, its versions, evidence and actions redirect to the notebook that continues it (`resolveLegacyNotebook`). Until the cut-over the pages below render inside that notebook page (their title in its h1, their names unchanged); a code connector (CyberArk, Entra PIM, the portal) keeps its page here. The list (`ConnectorsPage.tsx`) is gone: the stop banners and "Sync from repository" are on Platform › Capabilities, the instance in its Connection window (platform admins only).

The UI of connectors and actions as versioned content (ADR 0018 section 7): every connector definition, its versions, how KNOTS calls the product, the life cycle (deploy to TEST, owner approval, promotion, degraded, rollback, emergency stop and resume) and the evidence for internal audit. Built against the CN-020 routes; every response is validated with the generated zod schema and every body with the generated body schema before it is sent (`api.ts`).

| Path (`paths.ts`) | View | Operations |
| --- | --- | --- |
| `/admin/connectors` (sidebar: Platform › Bronze; read only for internal audit) | Every definition: product, role, capabilities, PROD and TEST versions, the instance host (platform admins only), "PROD loaded by n of n processes", the live state from the topology, the stop banner; "Sync from repository" | `listConnectorDefinitions`, `getTopology`, `syncConnectorDefinitions` |
| `/admin/connectors/$connectorId` | Overview (product, capabilities, role, the flows that read it), TEST and PROD, every version, "How KNOTS calls it" for the version PROD runs, the emergency stop and resume, mark degraded, rollback, "Which version was in force" (auditors, platform admins) | `listConnectorDefinitions`, `listConnectorVersions`, `getConnectorVersion`, `getTopology`, `emergencyStopConnector`, `resumeConnector`, `markConnectorVersionDegraded`, `rollbackConnector`, `getConnectorAsOf` |
| `/admin/connectors/$connectorId/versions/$version?against=prod\|<n>` | Commit, hashes, people, the justification; the promotion gate (in TEST); the structural and text diff (`#changes`); the validation checks, test runs, scenario runs and shadow runs (`#tests`); "How KNOTS calls it" and the files read only; Deploy to TEST, Run the tests, Run all checks and scenarios, Approve as owner, Promote to PROD | `getConnectorVersion`, `listConnectorVersions`, `getConnectorPromotionGate`, `getConnectorVersionDiff`, `listConnectorTestRuns`, `listConnectorScenarioRuns`, `listConnectorShadowRuns`, `deployConnectorVersionToTest`, `startConnectorTestRun`, `startConnectorScenarioRuns`, `approveConnectorVersionOwner`, `promoteConnectorVersionToProd` |
| `/admin/connectors/$connectorId/versions/$version/evidence` | The evidence bundle (audited read, fetched only here), "Download as JSON" in the browser | `getConnectorEvidence` |
| `/admin/connectors/$connectorId/actions/$actionId` | The kind's contract as data from code, the implementation (request, or the script and its test read only with coverage), the effective risk class and blast radius, the playbooks and automation rules using it, run counts | `getConnectorActionDetail`, `getConnectorVersion` |

## Who sees what

`permissions.ts` mirrors the `connector.*` rows of the policy (K17, K18); the UI only hides and explains, the API decides.

- `platform_admin`: everything, and sync, deploy, test runs, scenario runs, promotion, rollback, mark degraded, stop and resume, evidence. The instance host is shown to platform admins only, even if an answer carried it for another role.
- `soc_lead`: reads; **mark degraded** and **stop** (and resume, by another person than the one who stopped). No sync, deploy, promotion or rollback, no evidence.
- `auditor`: reads everything, the evidence bundle and "which version was in force"; **no mutating control** anywhere. The sidebar entry is under Platform › Bronze, marked read only.
- `approver`: the owner review of exactly the version under approval (CN-020's read path): its facts, changes and tests, and "Approve as owner". The lists, the gate and the evidence are not asked for.
- Everyone else gets "no access" and no connectors request is made.

Four-eyes is explained before the server refuses: Promote to PROD is disabled with the reasons linked by `aria-describedby` for the author, a contributor since PROD, the deployer, a version not in TEST, or a refusing gate; the gate itself shows each check's refusal in plain language (`connectors.reason.*`), for example "You wrote this version: another platform admin must promote it." A refused promotion (`409` or `403` with `details.gate`) replaces the checklist with the server's gate. Resume is disabled for the person who stopped.

## The justification (K15, BD-001)

Deploy to TEST and Promote to PROD need a justification: trimmed, 20 to 2000 characters, one paragraph without control characters (`justification.ts`, mirrored from the contract). The field says what is wrong as it is typed and the submit stays disabled until it is valid; the trimmed text is sent. A justification is shown as text everywhere (version facts, gate, evidence), never as HTML.

## What never reaches the screen

- No secret and no reference value: a definition names a slot, shown as "api-token (mapped)".
- No base URL: the instance address is instance configuration; only platform admins see its host. Request paths are shown below the definition's base path (`GET …/alerts_v2`); the base path appears only inside the read-only YAML as committed.
- No record value: test, scenario and shadow results are counts, ids, request names, expectation ids and field names. Error explanations come from `details.reason` or the code, never the server's message.

## Links from other views

- `links.tsx` `FlowInput`: the flow page names its input, "Input: connector defender-xdr v1, GET …/alerts_v2, Next-link paging (…)", linked to the connector page; only for `connector.read` roles and a source id that passes the id pattern.
- `links.tsx` `OpenConnector`: the topology panel's "Open connector", for the same roles as "Open flow" (platform admins, SOC leads); the id is checked with the id pattern before it becomes a link.
- `links.tsx` `SourceConnectorLink` (BD-007): in the Bronze band of Platform → Flows, each source row's "Open connector" (labelled "Open connector <id>"), for `connector.read` roles (`readsConnectors`). The source id is the connector id; only an id that passes the id pattern and is in `listConnectorDefinitions` becomes a link. Any other source (`portal`) says "No connector". While the definitions load, or if they fail, the cell stays empty.

## Strings and tests

All strings are in `messages.ts` (`connectors.*`). Tests: `connectors.test.tsx` (roles, list, connector page, stop and resume, rollback, refusals, as-of), `version.test.tsx` (facts, justification as text, gate, promote, refused promotion, deploy, diff, runs, owner review), `pages.test.tsx` (action page, evidence, flow input line, topology link), `a11y.test.tsx` (both themes, the promote dialog), `units.test.ts` (the compiled view, the justification rule, the role table, paths, the refusal catalog).
