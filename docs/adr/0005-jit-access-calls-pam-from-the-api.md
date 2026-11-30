# ADR 0005: JIT access calls the PAM from the API, not through the worker queue

- Status: proposed (needs the CISO office's acceptance before production)
- Date: 2026-10-30
- Deviates from: NFR-12 ("connector actions via durable queue with retries and idempotency keys") and backlog section 3 ("Worker: separate Python process for connector calls, isolates credentials and failures")
- Implemented in: `apps/api/src/vibesoar_api/access/` (VS-026)

## Context

"Connect" inside a ticket must check the policy, require a fresh step-up MFA, activate a role in Entra PIM or check out an account in CyberArk, and start a recorded session. All other connector actions go through the worker: the API writes an `action_runs` row and the Procrastinate task `vibesoar.actions.execute_run` calls the product.

JIT is different in three ways:

- **Step-up is bound to the request.** The step-up must be at most 5 minutes old when the role is activated, and it belongs to the browser session. A queued job runs later and in another process, so it cannot prove that the person who just re-authenticated is still the one acting.
- **The user waits for the result.** The analyst needs the session now, and the UI shows the steps live. A queue adds latency and needs polling for every step.
- **Revocation is tied to ticket state.** Resolving a ticket must end its sessions within one minute, and so must expiry, an approval timeout and a lost entitlement. This is a periodic sweep over sessions and tickets, which the API already runs in its lifespan for every replica.

## Decision

The access module calls the PAM, PIM and EDR connectors synchronously from the API process, through the same SDK runners as the worker (timeout, circuit breaker, validation of every answer, redaction of secrets). The NFR-12 properties are kept as follows:

| NFR-12 property | How JIT keeps it |
|---|---|
| Durability | The session row is committed as `activating` before the first PAM call. A crash cannot leave a role active without a record. Sessions stuck in `activating` are ended by the sweep after `VIBESOAR_ACCESS_ACTIVATION_GRACE_MINUTES` |
| Idempotency | Every PAM call carries an idempotency key, with fresh keys per attempt for deprovisioning |
| Retries | A failed connect deprovisions what was done and fails the session; the user retries. A failed end stays "revocation pending" and the sweep retries every 15 s |
| Outage degrades one part | Without a PAM connector, connect answers `409 pam_unavailable` (fail closed). The ticket keeps working |
| Safe expiry | Every activation and check-out is requested for the session's duration only (at most 4 hours), so the PAM ends it even if VibeSOAR is down |

## Consequences

- **The API process holds PAM credentials** (through the secrets provider). This weakens the credential isolation that the separate worker gives every other connector. A compromised API could request roles directly at the PAM, within what the PAM's service account may do.
- Mitigations in the code: activations are scoped per device for EDR and requested only for the session's duration, and each activation passes the ticket to the PAM as justification. Required in production: the PAM service account may only activate eligible roles (configured in the PAM, not in VibeSOAR). Each step is one audit record. Tier-0 targets always need two different approvers. Auto-approved sessions are flagged for an after-the-fact review.
- The connectors must be registered in the API process (`vibesoar_api.access.add_connector_factory`). **Pending (integration branch):** the demo wiring.
- The rate limiter (10 connects per user and minute) lives in process memory, per replica.

## Alternatives considered

- **Worker queue with polling**: the API writes the request, the worker activates the role, and the UI polls. This keeps credentials in the worker, but the step-up proof has to travel into the job (for example a signed, single-use step-up token with a 5-minute lifetime bound to the session id), and every step adds queue latency. It is the preferred direction if the CISO office does not accept the credential exposure above.
- **A dedicated access service** with its own credentials, called by the API. This isolates PAM credentials from both API and worker, but it adds a component for the demo.

## To accept this ADR

The CISO office confirms that the PAM service account's rights are limited as described. Or the team implements the worker variant with a bound step-up token, and this ADR is superseded.
