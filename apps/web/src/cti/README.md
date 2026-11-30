# CTI pages (`src/cti/`, AN-036)

The web side of ADR 0030 (CTI over STIX 2.1 and TAXII 2.1). Four parts, each plugged in by the
app's discovery conventions, so no other feature folder is edited:

| Part                                            | Where                                                                         | Discovered through | Operations                                                                          |
| ----------------------------------------------- | ----------------------------------------------------------------------------- | ------------------ | ----------------------------------------------------------------------------------- |
| The CTI attribute                               | entity drawer and entity page of `ip`, `domain` and `file` entities           | `entityViews.tsx`  | (the entity the drawer already loaded)                                              |
| "Report sighting"                               | incident pages (`type: incident`), slot `main.afterContext`, order -5         | `ticketSlots.tsx`  | `listActivity`, `getEntity`, `listActionRuns`, `previewSighting`, `requestSighting` |
| The CTI source                                  | advisory pages (`type: threat_advisory`), slot `main.afterContext`, order -11 | `ticketSlots.tsx`  | `getAdvisoryApplicability` (the advisory panel's query, one request)                |
| CTI sources (the connector page of `taxii-cti`) | `/cti/instances`                                                              | `routes.tsx`       | `getCtiInstances`                                                                   |

Every response is validated with the generated zod schema through `callApi`; every request
body with the generated body schema before it is sent. Free JSON inside a response (the entity's
`cti.<instance>` attribute, a run's `params` and `result`) is read by `model.ts`, field by field
against the contract's patterns; a value that does not pass is left out, never rendered raw.
Everything is text, never HTML.

## The CTI attribute (`CtiEntityView.tsx`)

Per instance (`cti.<instance>`, AN-032's shape): whether the entity matches an active indicator,
and each indicator with its state, producer, confidence, TLP, validity, types, collection and
STIX id. A revoked or expired indicator stays listed, not active. An indicator its source
restored is active again (Q8: the source's newest version decides); the view says so. An
indicator written as active but past `validUntil` now is shown as expired ("it no longer
matches").

## "Report sighting" (`SightingPanel.tsx`)

- **The candidates:** the entity references of the incident's activity, the ids its title and
  description quote in backticks, and the addresses, hashes and `ip:`/`domain:`/`file:` ids of
  its context sections (`model.ts`: `quotedIds`, `idsInData`, at most 25). A title or
  description the ticket's `maskedFields` names is no source (AN-083). Each is read with
  `getEntity`; an entity the reader cannot see (404) is simply not a candidate. This mirrors what
  the API reads (`vibesoar_api.cti.incident`); the API decides (`indicator_not_on_incident`).
- **The panel** appears only when an entity carries a CTI indicator or a sighting exists.
- **Report sighting** is offered to the incident's team (`mayWork`) for an active indicator whose
  TLP may leave the bank (not AMBER+STRICT, not RED). It asks `previewSighting` and shows the
  exact JSON of the envelope the API returned (`JSON.stringify` of the parsed answer, in a
  `<pre>`, as text), with the collection, the outgoing TLP, the count and times and the SHA-256.
  The request needs a justification (10 to 500 characters, one line) and the confirmation; it
  sends `requestSighting` bound to the preview's hash.
- **The sightings:** the incident's runs of `cti.publish_objects` with the key prefix
  `cti-sighting:`, newest first, each with its state: waiting for approval (with a link to
  Approvals; one approver who is not the requester decides there), sending, published (only
  when the run's `result.data.outcome` says so, after the read-back), not confirmed (also for a
  success without a readable outcome), failed, rejected or cancelled.
- **Refusals by their code only.** A refused preview or request shows `details.reason` through
  the catalog (`cti.refusal.<code>`); a `503` is "the CTI platform is not available"; `429` and
  `403` have their own text. A failed run carries only free text in `result.error` (for example
  `cti-sightings: sighting_leaks_internal_value` or `taxii-cti-publish: HTTP 503`): `refusalOf`
  maps a known code (a whole word of the text) or the SDK's outage wording (HTTP 5xx, connection
  failed, timed out, transport error, circuit) to its catalog text; anything else is "Failed"
  with no reason. The error text itself never reaches the page (tested). A structured reason
  code on the run would be better (a follow-up for AN-034's area).
- **NFR-12:** every call is its own query or mutation. A failing preview, run list or entity
  lookup degrades only this panel; the ticket page loads (tested), and its slot boundary
  catches a render error.

## The CTI source of an advisory (`AdvisorySource.tsx`)

`source` of `getAdvisoryApplicability` (AN-033): producer (or "Not shown to you" when the API
gives the producer's id without its name), instance, collection (its title when the API gives
one; always null for now), the report's STIX id and version. Nothing for an advisory without a
source. The applicability message ("no product was checked") stays in the advisory panel, as
the API returns it.

## CTI sources (`CtiInstancesPage.tsx`, `/cti/instances`)

For `connector.read` roles (platform admins, SOC leads, auditors, mirrored from
`connectors/permissions.ts`); everyone else gets an explanation and no request is made. Per
instance: running, switched off or stopped (emergency stop), whether the publish writer is
configured, and a table of the collections with their direction, "Reports become advisories",
and the last read's counts: read, accepted, context, refused per reason (the notebook's codes
and the seal's, each with its catalog label, "Other" for one the page does not know). The
worker records each read's `cti.ingested` (AN-050, `vibesoar_worker.cti_reads`); until a read
is recorded the API answers `lastRun: null`, shown as "No run recorded yet". A read that failed
part-way shows "Failed" with the reason and its code (the worker's own `silver_*` codes have
their text; any other code, such as a TAXII refusal, shows "The read from the server failed")
and "Counted before the read failed:" above what it counted. No secret reference, URL or
tenant is in the answer.

**Entry points.** Since AN-041 the sidebar links it: Platform › CTI sources, for the
`connector.read` roles only (`src/home/menu.ts`, `readsCtiInstances`); read only for internal
audit. The capabilities page of the `taxii-cti` source could link it too (noted for AN-090).

## Strings and tests

All strings are in `messages.ts` (`cti.*`). Tests: `model.test.ts` (the attribute, candidates,
run states, refusal mapping), `entityView.test.tsx` (active, expired, past validity, revoked and
un-revoked, text only), `sightings.test.tsx` (preview as text, request body, refusals per code,
preview changed, not sightable, read only, each run state including a refused run with its
reason and `not_confirmed` after read-back, an unknown error text never in the DOM, the CTI
outage degrading only the panel), `advisorySource.test.tsx`, `instancesPage.test.tsx` (counts,
a full read with the seal's refusals, a read that failed part-way with its code and counts so
far, a failure code from the server's side, no run yet, stopped, empty, error, deny by default
per role). The e2e flow is
`e2e/tests/24-cti.spec.ts` (proven in AN-090).
