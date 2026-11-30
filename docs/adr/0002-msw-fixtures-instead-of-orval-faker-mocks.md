# ADR 0002: MSW handlers serve the contract fixtures instead of orval's faker mocks

- Status: accepted
- Date: 2026-10-30
- Deviates from: backlog section 3 and ADR 0001, "orval generates the TypeScript client, zod schemas and MSW mocks"

## Context

Wave 3 (the web UI) was built in parallel with Wave 2 (the backend), so the UI agents needed an API that answers before the real one exists. orval can generate MSW handlers, but those answer with random faker data: a random ticket ID, a random state, random strings. A UI built against random data shows nothing of the demo story (`SEC-INC-48213`, rule `#88`, `FW-REQ-31402`). It also cannot be checked by a person, and the data can drift from what the Python side considers valid.

## Decision

- orval generates only the typed fetch client and the zod schemas (`packages/contracts-ts/orval.config.ts`).
- `packages/contracts` holds a valid and an invalid example for every model (`fixtures.py`). `vs-contracts fixtures` exports them to `packages/contracts-ts/src/fixtures.json`.
- `createMockHandlers(overrides?, baseUrl?)` in `packages/contracts-ts/src/mocks.ts` builds MSW handlers for every operation in `openapi.json` and answers with these fixtures.
- The web app starts MSW only in `vite dev`, and only unless `VITE_API_MOCKS=false`. The production build contains neither MSW nor the fixtures (`apps/web/src/shell/dist.test.ts` checks this).

## Consequences

- The UI, the Vitest suites and the Python contract tests use the same data, so nothing drifts between the two languages. A model change without a new fixture fails the tests.
- The fixtures hold one example per model. One context section, one workflow and one entity answer every id. Feature tests with richer needs keep their own data (`apps/web/src/ticket/test/fixtures.ts`, `apps/web/src/entities/test/graph.ts`). In `vite dev` with mocks, the ticket page therefore shows only the endpoint section.
- Mock mode is not a demo mode: nothing is stored. The demo runs with `VITE_API_MOCKS=false` (runbook, section 4.1).
- `pnpm --filter @vibesoar/contracts-ts generate` regenerates `openapi.json`, `fixtures.json` and the orval output together. `make test` fails when any of them is stale.
