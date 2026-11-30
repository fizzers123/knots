# Admin → Layers (LY-022)

The layer status, the Bronze counts, the backends, and the activation life cycle of an external layer backend ([ADR 0019](../../../../../docs/adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) sections 5 and 10, LAYERS L14, LG11, BD-001). Paths, operation ids and models come from the contract (tag `layers`).

## Reads

`layers.read`: `platform_admin`, `soc_lead`, `auditor`. Everybody else gets 403 `no_rule`. Answers carry ids, counts, hashes, versions and codes only; no Bronze row, payload, title or entity key is read.

| Route | What |
| --- | --- |
| `GET /layers` | The window is the retention, at most 32 days. Per source: Bronze items, bytes and budget drops, the Silver outcomes (`bronze_stats()`), signals joined to work items (`signal_stats()` correlated); the seals of the window; the gaps of the external backend (`bronze_counters.gaps`); `builtin` and the active external backend |
| `GET /layers/bronze/stats?from=&to=&sourceId=` | `bronze_stats()` per source and UTC day, at most 92 days |
| `GET /layers/backends` | `builtin` and every external backend with a report or an activation |
| `GET /layers/backends/{backendId}` | Its activations, reports and shipping per source (files, last shipped and reconciled, unshipped items, gaps). 404 for an unknown backend |

Not counted here yet: `evidenceItems` (the evidence copies are under the work item's row level security, and no count function exists for them), `verifiedHours` and `failedHours` (`vs-layers verify` reports them), and `shipLagSeconds` (the worker's metric `knots_layers_ship_lag_seconds`).

## The life cycle

Each step writes **one audit record** (an outbox event of aggregate `layer_backend`) carrying its justification where it has one, and **no activity entry**: there is no work item (BD-001). Every mutating route is rate limited (`VIBESOAR_LAYERS_MUTATIONS_PER_MINUTE`, 20).

| Step | Route | Who | Audit event |
| --- | --- | --- | --- |
| 1 | `POST /layers/backends/{id}/conformance-reports` | `platform_admin` | `layers.conformance_uploaded` |
| 2 | `POST /layers/backends/{id}/approve-owner` | an `approver` of the owner group (`VIBESOAR_CONFIG_OWNER_GROUP`, `ciso-office`), not the uploader | `layers.backend_owner_approved` |
| 3 | `POST /layers/backends/{id}/activate` | another `platform_admin` than the uploader and the owner approver | `layers.backend_activated` |
| 4 | `POST /layers/backends/{id}/deactivate` | any `platform_admin`, at once | `layers.backend_deactivated` |

1. **Upload.** The body is the output of `vs-layers conformance`. The API recomputes its SHA-256 for this backend and refuses a mismatch (`report_mismatch`). It checks the signature with the deployment's report key (`VIBESOAR_LAYERS_REPORT_KEY_REF`, default `layers/conformance-report-hmac-key`, from the secrets provider; LY-040). The API never loads the audit checkpoint key of ADR 0006. A signature it cannot verify is stored as `signatureVerified: false`, and no approval or activation accepts that report. `builtin` takes no reports (`builtin_backend`), and a report is uploaded once (`already_uploaded`).
2. **Owner approval** of exactly one report and its configuration hash, with a justification. It is an `approvals` row (`subjectType: layer_backend`, `subjectId`: the report). Refusals: `report_missing`, `report_mismatch`, `report_failed`, `report_unsigned` (also a `ci` report), `owner_not_in_team`, `owner_conflict`, `already_approved`.
3. **Activation.** The body names the report, adapter version, configuration hash, instance and owner approval again (a stale view activates nothing), with a justification and **`outsourcingAssessmentConfirmed: true`**: the admin confirms that the bank's FINMA/DORA outsourcing assessment exists in change management and is referenced in the justification. It is never inferred from the text. `vibesoar_policy.layers.backend_activation_allowed` decides; refusals: `report_missing`, `report_mismatch`, `report_failed`, `report_unsigned`, `own_request`, `owner_approval_missing`, `owner_conflict`, `justification_missing` (a missing or short justification is already a 422), `outsourcing_assessment_missing`, `already_active`, `another_backend_active`, `owner_approval_used`. **An owner approval is good for one activation only** (LY-040): an approval an earlier activation named, or one decided before the backend's last deactivation, is refused with `owner_approval_used`; after a deactivation the owner group approves the report again. Activations are serialised by an advisory lock, and the `layer_backends` trigger checks the report once more. The audit record `layers.backend_activated` names the row (`activationId`) with its report, version, configuration hash and instance: the worker's loader loads no activation without that record of its own.
4. **Deactivation** needs no second person and no justification (one may be given). Every worker's loader sees it within 5 s. Refusals: `not_active`, `builtin_backend`.

The refusals are 409 with `details.reason`; a caller without the role gets 403 `no_rule`.

## Tests

`apps/api/tests/layers_admin/` (one throwaway database, each test rolled back): the whole life cycle with its audit records and no activity entry; every refusal above, a reactivation without a new owner approval among them; the report key (its own reference, never the checkpoint key); the reads by role and that no payload value appears in them.
