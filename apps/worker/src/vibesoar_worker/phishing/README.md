# KNOTS Simple Phishing Triage (`vibesoar_worker.phishing`, SM-014)

The catalog of the decision point `phishing_triage` ([ADR 0016](../../../../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md)). The notebook is `capabilities/detection/decide-phishing-triage.ipynb` ([capabilities/README.md](../../../../../capabilities/README.md)); it continues the flow `simple-phishing-triage`.

- `decision_spec.py` registers the `DecisionSpec` (discovered by `flows.decisions.spec_for`, also in the scenario child, so keep it light):
  - **finding kinds:** `auth_failed`, `auth_passed`, `auth_results_missing`, `sender_reputation`, `sender_unknown`, `url_reputation`, `risky_attachment`, `sandbox_verdict`, `campaign_match`, `no_indicator`;
  - **message keys:** `phishing.finding.<kind>`, each with a text in `apps/web/src/phishing/messages.ts` (a test checks both sides);
  - **TEST pipeline:** three synthetic mails (a phish, a newsletter, one without authentication results) and a synthetic graph that knows the newsletter domain.
- **No default:** the point is fail closed. Without a promoted flow, or when its run fails, the verdict is `unknown` with the platform's `no_decision` finding, and a person triages.

The intake side (the context per reported mail, the request, the system note) is in [`vibesoar_worker.signals.phishing_triage`](../signals/README.md#phishing-triage-sm-014).

Tests: `apps/worker/tests/phishing/`, `apps/worker/tests/signal_intake/test_phishing_triage.py`.
