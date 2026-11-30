# `vibesoar_worker.cti_publish`: the publish step of sightings (AN-034)

ADR 0030 CT6. `vibesoar_api.cti` previews and requests a sighting; its run of `cti.publish_objects` (key `cti-sighting:<UUID>`) waits for one approval. Once approved, the action engine (`vibesoar.actions.execute_run`: retries with backoff, the `queued → running` claim, NFR-12) executes it through `SightingPublisher`, connector id **`cti-sightings`**, which importing this package registers with the engine (`actions.runtime.add_connector_factory`).

## Orchestration only

`cti-sightings` holds no transport, no egress policy and no secret reference. Every call to the product goes through the broker of a content definition, as this process's content runtime loaded it (`vibesoar_worker.connectors.optional_connector`: the active version under `content` and `notebooks`, the shipped definition under the baselines; never a kernel bridge):

| Definition | Identity | What the step asks it |
| --- | --- | --- |
| `taxii-cti-publish` | the push collection's own low-privilege writer (`taxii-cti-publish/api-token`, `knots-sightings-writer`) | `cti.publish_objects`: the POST of the envelope (its result the status's id, state and counts, `taxii_status`); `cti.status`: the status by its id (a status is its poster's) |
| `taxii-cti` | the reading account (`taxii-cti/api-token`) | `cti.object`: the sighting by its KNOTS id (`match[id]`); `cti.objects` with `addedAfter`: the read collections' objects added since the POST, where a platform rewrote the id |

So the broker's guardrails hold on every call: egress and pinning (CG2), the secret attached by the broker (CG1), the path and header checks (CG3, CG4), the write budget of one write for the one collection (CG12), and the `testing` mark (CG14: a run on a work item tagged `testing` never posts). A connector that is not a definition's own (a kernel bridge, an Act notebook, any other) is refused (`definition_connector_required`). The engine looks up Act notebooks by the executing connector's id, `cti-sightings`, so a promoted Act notebook of `taxii-cti-publish` never runs in the step's place.

## What the step does

1. **Checks again, before anything leaves** (system scope; `sighting.py` and `incident.py` are the API's byte for byte, `tests/cti_publish/test_shared_files.py`):
   - both instances of the `connectors` version in force are there and switched on (`instance_not_configured`, `instance_stopped`); the reading instance names one publish collection, the run's, and the writer's names the same `instanceId` and the bank's identity;
   - the run's key is the sighting's own and its id is the UUIDv5 of that instance, the run's incident and the indicator (`sighting_not_of_this_run`): a run `requestSighting` did not build sends nothing;
   - the objects are exactly a KNOTS sighting (`shape_problem`); the indicator is still on the incident and active now; the TLP sent is not below its own; no value of an internal entity of the incident leaks (`sighting_leaks_internal_value`).

   A refusal fails the run with its code (no retry), and nothing is sent.
2. **POST once.** The status id of the accepted POST is recorded for the run (`cti_sighting_posts`, migration 0052). A retry of the run never posts again: it reads that status and the sighting back. A POST that failed before an answer leaves no record, so the next attempt posts; the server then keeps one object, since the sighting's id and version are the same.
3. **Status**, with the writer, at most twice per attempt (the POST's answer, one read). Still pending: a retryable error, so the engine's retries (2, 4, 8, 16 s) are the pause between reads; the step never sleeps.
4. **Read-back** with the reader: the KNOTS id in the publish collection (where the reader may read it; a `403` or `404` from the product is skipped) and in the read collections, then the read collections' objects added since a minute before the recorded POST (`served_as`: `extensions[...].stix_ids`, `x_opencti_stix_ids`). An outage, a broken answer or a refusal before sending fails the attempt instead of reading as "not found". The object found must carry the TLP sent.

The result is `CtiPublishResult` (`ActionRun.result.data`): `published` only when the status is complete **and** the read-back found the sighting with its TLP; otherwise `not_confirmed`, also when the status says complete (OpenCTI reported "complete" for a sighting it dropped). `httpStatus` is `null`: the broker does not expose the code. The `action_run.succeeded` event carries `outcome`, and its note reads "KNOTS ran Publish STIX objects to a TAXII collection: published via Cti Sightings" (or "not confirmed"): one activity entry and one audit record. A CTI outage fails only this run after the engine's retries; nothing else waits for it.

## Tests

`apps/worker/tests/cti_publish/`, over the two definitions' brokers against the mock's TAXII servers in process (never the mock world on :8010):

- one sighting in `knots-sightings`, and a retry after a failed status read never posts again; a pending status is retried by the engine without a second POST;
- `where_sighted_refs` is the bank and there is no marking-definition object; the writer posts and polls, the reader reads;
- the OpenCTI-like server's rewritten id and TLP 1.0 marking; a sighting it drops while its status says complete ends `not_confirmed`;
- the note says `published` or `not confirmed`, with one activity entry and one audit record through the writers;
- nothing is sent for another key, an internal value, a tampered envelope, an indicator revoked since the approval, or a stopped instance; an outage fails only the run;
- a bridge in place of the definition is refused; an Act notebook of `taxii-cti-publish` is never looked up; a `testing` work item never reaches the push collection; the POST counts against the write budget and carries no `Idempotency-Key`;
- demo version 2's two instances; the pure parts (ids, TLP, shape, leak check).
