# ueba/ (SM-010, FT-020): the UEBA score in the entity drawer, and the risk page of a user

A per-kind view for `user` entities (convention "entity views per kind" in
`apps/web/README.md`, discovered through `entityViews.tsx`). It reads the public
`attributes.ueba` of the entity (`vibesoar_worker.ueba.models.UebaScore`; the entity
response is validated with the generated zod schema, the attribute is read defensively in
`score.ts`) and shows:

- the score ("14 of 100"), band, verdict and peer group;
- the factors with their points; restricted factors (HR need-to-know) show only
  "Restricted (HR need-to-know)", unavailable ones "No data source";
- who scored it (SIMPLE S6): "Scored by KNOTS Simple UEBA, flow simple-ueba v1" for a
  decision of the flow, "Scored by the KNOTS default (KNOTS Simple UEBA): no decision flow
  in PROD" for the fallback (the reason from `decision.fallbackReason`), "Imported from
  <connector>" in overlay mode.

Nothing is shown for a user without a score. The previous score stays visible while a new
one is pending (the worker writes the attribute only when a decision is finished), so this
view has no "pending" state; the full decision provenance UI is SM-021's.

`messages.ts` holds the view's strings and the texts of the decision point's message keys
(`ueba.factor.<name>`, `ueba.factor.unavailable`); a worker test checks that every key the
worker's catalog allows has a text here.

Tests: `UebaScoreView.test.tsx` (flow, default with and without a reason, overlay,
restricted and unavailable factors, malformed attributes, the registration).

## Look (RD-028, Workstation)

The band is the UI kit's `Severity` (dot plus the band's word). The score is in the mono face.
Restricted factors (HR need-to-know) still show only their name and "Restricted"; the public
score leaves them out as before.

The view links to the user's risk page ("Open the risk page", `/ueba/users/<login>`).

## The risk page (FT-020)

`/ueba/users/$userId` (`paths.ts`, `routes.tsx`, `UserRiskPage.tsx`) reads `getUserRisk`
(`api.ts`, validated with the generated zod schema; the API is `vibesoar_api.ueba_risk`) and
shows:

- one score window per source, named "Score: KNOTS Simple UEBA" (`provider: builtin`),
  "Score: Product <connector>" (overlay) or "Score: Exabeam's alert risk" (`mode:
  alert_risk`, FT-022): the score, band, verdict, peer group, window, who scored it and
  when. Two sources are shown side by side, never blended. An alert risk is labelled
  "Highest alert risk", scored by "Exabeam (alert risk)", with a note that the product
  scores alerts, not users, and that the number is never added to KNOTS Simple UEBA's;
  it has no history window, and its factors are "Alerts behind it" (each alert with the
  product's score, rules and techniques). Which sources the API sends is the UEBA
  `detect` step provider's (`vibesoar_api.ueba_risk.providers`);
- "Score over time": the finished decisions, oldest first, with a bar per score, and a
  column "With restricted factors" only when the API sent those values;
- "Factors and evidence": per factor its points of its weight, the kind of events behind it
  (sign-ins, data access, endpoint, HR, privilege use, other), what was observed, the
  counts against the peer group (`evidence`, labelled from `ueba.evidenceKey.*`) and its
  points over time;
- the restricted factors (HR need-to-know): without the topic the API masks them, and the
  page says that one exists ("1 restricted factor (hr need-to-know) is part of this user's
  risk…"), shows its name and "Restricted", and nothing of its value. A holder of the topic
  sees the factor and "With the restricted factors: 78 of 100…", and is told the read is
  audited;
- "Linked work items" (peek links, the title as the API masks it: the placeholder where the
  item's `maskedFields` names it, AN-083; the class and whether a
  signal or an activity links it) and "Linked entities" (drawer links with the edge);
- "Report a possible account compromise" (ADR 0029 IR9, Q6 decided A; AN-023): a reason
  (required) and a priority (default from the band); it calls `openUserRiskCase`, which
  opens a confidential incident for SOC L2 (the first detection team), and goes to it. The
  page offers no way to open an insider risk case (IRG1). 403, 409, 422 and 429 get their
  own sentence; response text is never shown.

States: loading, not found (404, also for an invalid user id), failed with "Try again", no
score (no case button), and the score windows. Strings are `ueba.risk.*`, `ueba.case.*`,
`ueba.evidence.*`, `ueba.evidenceKey.*` and `ueba.edge.*` in `messages.ts`.

Tests: `UserRiskPage.test.tsx` (the departing RM as SOC L1 and as a holder of the topic,
two sources, KNOTS Simple UEBA next to Exabeam's alert risk, the alert risk alone, no score, 404, a failed load and retry, reporting a possible account compromise and its refusals, the
link from the score view).
