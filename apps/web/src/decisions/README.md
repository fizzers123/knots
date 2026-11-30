# Decision provenance (`src/decisions/`, SM-021)

Who produced a decision of a KNOTS Simple capability (SIMPLE S4 to S6, ADR 0016), shared
by every capability view. A `Decision` is the contract's
`vibesoar_contracts.decisions.Decision`; no route returns a bare one yet (capabilities
embed it in their records or entity attributes), so there is no generated zod schema for it.

```tsx
import { DecisionProvenance, readDecision } from "../decisions";

const decision = readDecision(entity.attributes.assessment); // undefined if malformed
{decision && <DecisionProvenance decision={decision} roles={me.user.roles} />}
```

## What it shows

| Status | Text |
|---|---|
| `pending` | "Pending: KNOTS Simple Identity Governance decides, usually within a few seconds." (`role="status"`) |
| `decided` | "Decided by KNOTS Simple UEBA, flow simple-ueba v3 (commit 5a7c9e1)"; platform admins also get "Open flow simple-ueba v3" (the version page), everyone else plain text |
| `fallback`, point `knots_default` | "Decided by the KNOTS default of KNOTS Simple Vulnerability Prioritisation: no decision flow in PROD" |
| `fallback`, fail closed | "Failed closed: cannot be judged and counts as high risk (the decision flow's run failed)" |
| `failed` | "Not decided: the decision flow's answer was rejected" |

- **Fail closed** is read from the record (the platform finding `no_decision` /
  `decision.fallback.<reason>`) or from the point's `FallbackMode` (`DECISION_POINT_INFO`).
- The producer is the **point's** product (`decisions.simpleName.<point>`), so phishing
  triage reads "KNOTS Simple Phishing Triage", not "KNOTS Simple Detection".
- **Canary decisions** (`testing: true`) render nothing.
- `showOutcome` adds the verdict, the risk class, the score and the number of detections.

## Need-to-know (NFR-07)

The `ueba_user_risk` record holds the full score, HR factors included. `visibleScore(record,
needToKnow)` drops every factor with a `needToKnow` topic the reader does not hold and
subtracts its points; `DecisionProvenance` uses it with `needToKnow={[]}` by default, so a
restricted factor is never shown and never counted unless the caller passes the topic
(only do that when the API already sent this reader the factor in the clear). A factor
whose topic cannot be read stays restricted.

## Platform finding texts

The worker writes `decision.fallback.<reason>` into fail-closed records. Feature keys start
with their folder name, so the web texts are `decisions.fallback.<reason>`:
`platformMessageKey(messageKey)` maps one to the other (`decisions.fallback.unknown` for a
reason the web does not know, `undefined` for a capability's own key). Capability views
call it before their own catalog:

```ts
const key = platformMessageKey(finding.messageKey) ?? ownKey(finding);
```

## Exports

`readDecision`, `DecisionProvenance`, `provenanceOf`, `provenanceText`, `visibleScore`,
`platformMessageKey`, `mayOpenFlows` (platform admins), `DECISION_POINT_INFO` (capability,
stage, fallback per point), `stepOfStage` (`detect` → detect; `score`, `assess`, `triage` →
investigate), `simpleNameKey`, and the types.

## Look (RD-028, Workstation)

With `showOutcome`, the risk class is the UI kit's `Severity` (dot plus the catalog's word)
inside its `dd`; an unknown class stays plain text. The provenance line is unchanged.

## Tests

- `points.test.ts` reads `DECISION_POINT_STAGES`, `DECISION_POINTS` and `FallbackReason`
  from the Python contract and the worker's platform finding, and fails when the mirror,
  the product names or the catalog drift.
- `provenance.test.ts`: every status and fallback mode, the reader's refusals, the platform
  keys, the need-to-know rule.
- `DecisionProvenance.test.tsx`: every state rendered, the link for platform admins only,
  canary decisions hidden, the outcome with and without HR need-to-know, a11y in both themes.

## Adopting it in a capability view

The capability views of SM-010 to SM-014 have their own small provenance lines
(`ueba/score.ts`, `firewall/DecisionCard.tsx`, `phishing/verdict.ts`, `portal/Sod.tsx`).
They can replace their "who decided" line with `<DecisionProvenance decision={…} />` and
their `decision.fallback.*` handling with `platformMessageKey`, keeping their own outcome
and finding rendering.
