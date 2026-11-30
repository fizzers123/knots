# Layers UI (`src/layers/`, LY-021)

Bronze, Silver and Gold in the web app ([ADR 0019](../../../../docs/adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) sections 2, 3.3 and 4). This folder holds Platform → Pipeline (the page headed "Pipeline" since NB-070), the shared layer helpers and the ticket slot that mounts the Lineage panel. The other parts live where they are shown:

- `src/flows/`: the bands of Platform → Flows, the flow page's layers, the recorded shadow run and reprocessing;
- `src/admin/`: the topology by layer;
- `src/ticket/lineage/`: the Lineage panel and the raw view.

Strings: `layers.*` here, `flows.layers.*`, `flows.reprocess.*`, `flows.recorded.*`, `flows.window.*`, `admin.topology.bands.*` and `ticket.lineage.*` in their folders' `messages.ts`.

## Platform → Pipeline (`/admin/layers`, `layersRoutePaths.page`)

| Who | What |
| --- | --- |
| `platform_admin` | everything below, and "Deactivate" on an active external backend |
| `soc_lead`, `auditor` | the same, read only: no button, field or form |
| everyone else | the no-access message; nothing is requested |

The sidebar shows it as "Pipeline", second in Platform after Capabilities, for platform admins, SOC leads and auditors (read only), like the topology (`src/home/menu.ts`, `src/shell/groupSidebar.ts`). NB-070 (ADR 0021 section 8): the page keeps the platform view (backend, seals, retention, evidence) in Workstation windows; the windows Bronze, Silver and Gold keep their names (BD-007), "Items per source and UTC day" is the grid of the mockup (sources under their capability, the days across, ▲ where the budget dropped payloads), and every source id links to its Bronze card on its capability page (`listCapabilities`).

The page shows counts, ids, hashes and versions only, never a Bronze item, payload or work item. What it counts sits under the layer it counts (BD-007). Each layer is a region headed "Bronze", "Silver" or "Gold" (`h2`, `layers.layer.*`), with the layer's hint as its explanation:

- **Backend in use** (`getLayers`): `builtin` and an active external backend, with what each keeps, its classification cap, adapter version, configuration hash and shipping lag. A notice appears when Bronze recording is switched off.
- **Bronze**, with these `h3` sections:
  - **Bronze items per source**: items, size and payloads dropped by the budget, over the API's window, which is the retention (at most 32 days). `portal` says "Not recorded in Bronze".
  - **Bronze per source and day** (`getBronzeStats`): the last 7 UTC days up to the end of today, so the query key is stable for a day. It loads on its own, so it shows even when `getLayers` fails.
  - **Retention**: unlinked items, linked items (as long as the work item), canary items, seals, and the byte budget per source and day.
  - **Seals and integrity**: hours sealed, verified and failed, the last seal, reads stopped by a hash mismatch, and evidence copies.
  - **Gaps** per backend, source and day.
- **Silver**: per source in the window, the signals and the items ignored, rejected or found duplicate.
- **Gold**: per source in the window, the work items opened and the signals joined.
- **External backend** (`listLayerBackends`, then `getLayerBackend` per backend; ids are checked before they become a path):
  - shipping per source (lag, unshipped items, reconciliation, mismatched hours, gaps);
  - the conformance reports with every case and whether the signature is verified;
  - the **activation history**, newest first, with who activated, who uploaded the report and who approved for the owner, the justification and the reason.

  **Deactivate** (platform admins, an active backend) needs a reason. A justification is optional, but when one is given it must be valid. The body is checked with the generated zod schema before it is sent. A refusal is explained from `details.reason` (`not_active`, `builtin_backend`, …), never from the server's message.

There is no activation form here. Activation needs a signed `vs-layers conformance` report, the owner's approval and `outsourcingAssessmentConfirmed` (LY-022), and is done through the API. A later form must carry the outsourcing confirmation checkbox and the justification.

## The justification (BD-001)

`justification.ts` repeats the contract's rule:

- plain text, trimmed;
- 20 to 2000 characters, counted as code points like the API counts them;
- no C0 or C1 control character, so no line break.

`JustificationField` explains what is wrong while the person types. The submit button stays disabled until the text is valid. It is used for reprocess requests (required) and deactivation (optional). The text is shown back only as plain text.

## Files

- `api.ts`: queries, the deactivate mutation, error keys, and the 7-day and 24-hour windows.
- `access.ts`: who reads, deactivates, requests and decides, mirrored from `roles.yaml` and `vibesoar_policy.layers`. The API decides.
- `format.ts`: the layer's catalog key, the layer a flow reads (Silver reads Bronze, Gold reads Silver), and sizes.
- `justification.ts`, `JustificationField.tsx`.
- `LayersPage.tsx`, `routes.tsx`, `paths.ts`, `Layers.module.css` (tokens only, no inline style).
- `ticketSlots.tsx`: the Lineage panel in the ticket page's `main.afterContext` slot (order 20, after the activity feed and the auditors' audit trail), for roles with business data only.

## Tests

- `units.test.ts`: the justification rule, layer names, sizes, windows, the role checks, the raw view's text and escapes, the flows by layer and the topology's bands.
- `layers.test.tsx`: the Pipeline page per role (no request without access, no mutating control for SOC leads and auditors), the Bronze, Silver and Gold headings with their sections, every section, external backends, flags, deactivation with its body and refusals, and response validation.
- `a11y.test.tsx`: every LY-021 page, panel and dialog in both themes.
- Elsewhere:
  - `src/flows/layers.test.tsx`;
  - `src/admin/topologyBands.test.tsx`;
  - `src/ticket/lineage.test.tsx`;
  - `src/ticket/lineageXss.test.tsx`;
  - `src/home/menu.test.ts` (the menu entry, and the pipeline pages by layer);
  - `src/home/menuLayers.test.tsx` (the menu's Bronze, Silver and Gold subheadings).
