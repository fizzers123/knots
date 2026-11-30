# firewall/ (SM-011, FT-010): firewall decisions and proposing a change

The web part of KNOTS Simple Firewall Rule Management: the **risk assessment** of a
firewall change and the **recertification selection** of a rule, both decided by decision
flows (ADR 0016) and stored on the firewall records by the worker. SM-021 builds the full
decision provenance UI later; this is the small view.

```
ticketSlots.tsx            the risk assessment on FW-CHG work items (slot main.afterContext, order -20)
ChangeAssessmentPanel.tsx  loads the change, then its change record; polls every 3 s while pending
entityViews.tsx            the decision on firewall_rule entities in the drawer (rule: selection,
                           change record: assessment)
DecisionCard.tsx           "Assessment pending", or verdict, risk, findings and who decided
decision.ts                reads the contract `Decision` from entity attributes (defensively)
queries.ts                 query options; responses validated with the generated zod schemas
messages.ts                strings (keys firewall.*), including the finding catalog
```

## Propose a change (FT-010)

```
ProposeFromTicket.tsx      "Propose a firewall change" on SEC work items (slot main.afterContext, -18):
                           change a rule or request a new one; loads the rules only when asked
ProposeChangeForm.tsx      narrow / modify / remove (disable) one rule: Preview, then Submit (FW-CHG)
ChangePreview.tsx          what changes, the reference risk with findings, paths before and after,
                           the touched rules with provenance (request ticket link, owner, team)
RequestRuleForm.tsx        a new rule between two zones: path analysis first, then a FW-REQ through
                           the portal's createFirewallRequest (justification names the ticket)
ChangeWorkflowPanel.tsx    on FW-CHG (slot main.afterContext, -19): four eyes (owner, then the owner
                           team; never the requester), dry run, confirmation, step-up, push, verify
proposal.ts                the form's values, checks (CIDR with zero host bits, names, services)
                           and the request body; only the lists that change are sent
entityViews.tsx            also "Propose a change" in a rule's drawer, from the ticket of the page
```

- **Preview first.** Submit is enabled only for the body the shown preview is for; any
  edit hides the preview and asks for a new one. The preview (`previewFirewallChange`)
  creates nothing.
- **Risk.** The preview's risk is KNOTS' reference check; the assessment that informs
  the approvers is the decision flow's, shown by the assessment panel after submit.
- **Workflow.** The FW-CHG's own page: the firewall team submits it with the state
  controls, approvals go through the Approvals inbox (`decideTicket`), and the panel
  pushes only after a dry run and a ticked confirmation; `401 step_up_required` shows
  "Verify with MFA" (nothing pushed). Verify reads the rule back and closes the change.
- **Masked provenance** (AN-113). `Provenance` (the preview's touched rules, the
  new-rule request's matching rules and the network panel's rules, from `listFirewallRules`
  and `getFirewallRule`) shows the CID placeholder (`CidPlaceholder`, the `ticket.cid.*`
  strings) for a `reason` or `nextReviewAt` its `maskedFields` names, decided from that
  list only, never "none".
- **Strings.** `firewall.propose.*`, `firewall.preview.*`, `firewall.path.*`,
  `firewall.request.*`, `firewall.workflow.*`; findings reuse `firewall.change.*`.

## Data

- `getFirewallChange` (`GET /firewall/changes/{ticketId}`, key
  `["ticket", id, "firewallChange"]`) for the rule id. A 403 or 404 (a FW-CHG created as
  a plain work item) shows nothing.
- `getEntity` of the change record `<rule id>~<ticket id, lower case>` (same key as the
  drawer). Its `attributes.assessment` is the contract `Decision`; a rule's
  `attributes.recertificationSelection` likewise. Since FT-010 the contract also carries
  them as `FirewallChange.assessment` and `FirewallRule.recertification`; these views
  still read the entity (one source for the drawer and the work item), so `readDecision`
  validates the shape by hand and treats anything malformed as no decision.

## What it shows

- **Pending:** "Assessment pending", and that the change counts as high risk until then.
- **Decided:** the verdict ("Review closely"), the risk class, each finding as a catalog
  text filled with the finding's fields (`firewall.change.*`, `firewall.recert.*`), and
  "By KNOTS Simple Firewall Rule Management, flow simple-firewall-risk v1".
- **Fallback:** "By the KNOTS default: no decision flow in PROD" (or the run's reason).
- Always: the assessment informs the approvers and approves nothing.
- **Masked** (AN-109): where the change record's `maskedFields` names
  `attributes.assessment` (its decision time would give the ticket's masked dates away),
  the card keeps its title and shows the CID placeholder (`MaskedDecisionCard`), on the
  work item and in the drawer, decided from that list only.

Everything is plain text from the catalog; a flow never supplies text.

## Look (RD-028, Workstation)

The decision card is a raised Workstation panel (`bevelRaised` on `--color-raised`), in the
entity drawer and on FW-CHG work items. The risk class and each finding's severity are the UI
kit's `Severity` (dot plus word, with the catalog's words); an unknown value stays plain text.
Retry is the kit's small `Button`. Names, roles and texts are unchanged.

## Tests

`propose.test.tsx` (FT-010): the checks of `proposal.ts`; preview before submit, the body
sent twice identical, a new preview after an edit, field errors without a request, the
API's `not_narrowing`, the three kinds; the card on an incident; a new-rule request with
its path analysis; the workflow panel (four eyes, dry run before confirmation, step-up,
verify).

`firewall.test.tsx`: pending, decided and fallback on the FW-CHG work item (MSW), no
panel without a change record, the selection in the drawer view, malformed attributes.

`maskedRecord.test.tsx` (AN-109): the placeholder for a masked assessment on the work item
and in the drawer, the assessment for a cleared reader.

`maskedProvenance.test.tsx` (AN-113): the placeholder for a masked reason and next review,
a real reason that equals the marker shown, both values for a cleared reader, "none" for
a rule with no review scheduled.
