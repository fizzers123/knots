# @vibesoar/web

The KNOTS browser app: React 18, Vite, TanStack Router and Query, CSS modules with
design tokens. VS-030 owns the shell (`src/shell/`), the tokens (`src/styles/`) and the
i18n catalog (`src/i18n/`). Feature issues (VS-031 to VS-037) add folders next to them
and **never edit the shell**: routes and strings are discovered by convention.

```
src/
  main.tsx            bootstrap (theme, MSW in dev, router, providers)
  shell/              layout, top bar, sidebar, global search, route registry, test helpers
  styles/             tokens.css (light and dark), base.css (reset, font, focus)
  i18n/               core English catalog, translator, feature message registry
  <feature>/          routes.tsx, messages.ts, components (queues/, ticket/, entities/, ...)
```

## Brand (KN-010)

The product is called **KNOTS**, always in capitals (ADR 0010). The package scope
`@vibesoar/*`, the theme storage key `vibesoar.theme` and other internal identifiers keep
the code name; people never see them.

- The name and the tagline ("One platform. Every security process. Connected.") are the
  catalog entries `app.name` and `app.tagline`. Never write the product name into a
  component or a feature message; use `t("app.name")`.
- The mark is `src/shell/KnotsMark.tsx`, the knot from `public/brand/knots-mark.svg`
  inlined so `currentColor` and the tokens colour it (`className` for the knot,
  `nodeClassName` for the five nodes). It is decorative and always stands next to the
  name. The top bar's green title plate shows it with the name (RD-003). Home has no
  brand panel (RD-012).
- The favicon is `public/brand/favicon.svg`. Logo files, colours, clear space and the
  rules for using them are in `public/brand/README.md`.
- The Keycloak login page uses the matching theme in `infra/keycloak/themes/knots/`.
- `src/shell/brand.test.ts` fails on a visible old product name in `index.html`, the
  catalog, the login theme and the docs (`README.md`, `docs/demo-script.md`,
  `docs/runbook.md`, this file); `src/shell/dist.test.ts` does the same for the built
  `dist/`. Lowercase `vibesoar` and `VIBESOAR_` (identifiers) are allowed. A few feature
  messages outside the shell still carry the old name; they are listed verbatim in
  `src/shell/test/brandName.ts` (`PENDING_FEATURE_KEYS`) until their owners rename them.

## Running

```sh
pnpm --filter @vibesoar/web dev        # http://127.0.0.1:5173, API answered by MSW mocks
VITE_API_MOCKS=false pnpm --filter @vibesoar/web dev   # real API via the /api proxy (:8000)
pnpm --filter @vibesoar/web build      # tsc and production bundle into dist/
pnpm --filter @vibesoar/web test       # Vitest (jsdom), including the dist scan
```

In `vite dev`, MSW answers every operation with the contract's demo fixtures
(`createMockHandlers()` from `@vibesoar/contracts-ts`). The worker script is served by a
dev-only middleware from `node_modules/msw`, so nothing mock-related reaches `dist/`.

A feature can give `vite dev` a richer state than the fixtures in
`src/<feature>/devHandlers.ts` (`export const handlers: readonly HttpHandler[]`, LV-021):
`src/shell/devMocks.ts` loads them before the fixtures, and a handler that returns nothing
falls through. `src/flows/`, `src/tags/` and `src/admin/` do (a failed scenario, a degraded
flow, tagged work items, the KNOTS Simple decision flows of the capability page); `localStorage.setItem("vibesoar.dev.user", "admin2")` (or
`"pfrei"`) shows the admin views. `src/flows/devHandlers.test.ts` checks every such answer
against the zod schemas.

## Convention: feature routes

Each feature folder exports its routes from `src/<feature>/routes.tsx`. The shell finds
every such file with `import.meta.glob("../*/routes.tsx")` and mounts the routes under
its layout (top bar, sidebar, main area).

```tsx
// src/queues/routes.tsx
import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { QueuePage } from "./QueuePage";

export const routes: RouteFactory = (parent) => [
  createRoute({ getParentRoute: () => parent, path: "/queues/$queueId", component: QueuePage }),
];
```

Rules, enforced at start-up by `collectFeatureRoutes` (it throws `RouteRegistryError`):

- export `routes`, a function that receives the shell's root route and returns an array;
- every returned route uses that `parent` and has a `path` (nest further children with
  `addChildren` as usual);
- `/` belongs to the shell and no two features may register the same path;
- `shell`, `i18n` and `styles` are not feature folders.

Route `context` contains `queryClient`, so loaders can call `context.queryClient.ensureQueryData`.

The shell links to these paths (`src/shell/paths.ts`); the owning feature registers
them, from the same constant where it can. An unregistered path shows "Page not found".

| Path | Linked from | Registered by |
|---|---|---|
| `/queues/$queueId` | sidebar: My work, the topics | VS-031, KN-020 `queues/` |
| `/tickets/$ticketId` | search, palette, lists | VS-032 `ticket/` |
| `/entities/$entityId` (entity id such as `device:laptop-zh-0412`) | search, palette | VS-033 `entities/` |
| `/rules/$ruleNumber` (`#88` in markdown) | activity feed | shell |
| `/approvals` | sidebar: My work | VS-035 `actions/` |
| `/compliance/frameworks`, `/compliance/frameworks/$frameworkId`, `/compliance/reporting` | sidebar: Compliance | VS-037 `compliance/` |
| `/create`, `/create/$ticketType` | top bar: New ▾ | KN-021 `create/` |
| `/shift-handovers` | sidebar: My work; Home | KN-026 `shifts/` |
| `/portal`, `/portal/report`, `/portal/access`, `/portal/firewall`, `/portal/requests`, `/portal/requests/$ticketId` | sidebar: Portal (employees) | KN-024 `portal/` |
| `/admin/automations` | sidebar: Platform (platform admins, SOC leads) | KN-023 `admin/` |
| `/admin/sources`, `/admin/flows`, `/admin/flows/$flowId` (its versions and diff), `/admin/connectors`, `/admin/connectors/$connectorId` (its versions, evidence and actions) | redirects since NB-070: to `/admin/capabilities`, or to the notebook that continues the flow or connector | KN-023 `admin/`, KN-025 `src/flows/`, CN-030 `src/connectors/` |
| `/admin/tags` (`tagRoutePaths.catalog`) | sidebar: Platform (SOC leads) | LV-021 `tags/` |
| `/admin/capabilities`, `/admin/capabilities/$capability`, `…/notebooks/$stem`, `…/notebooks/$stem/edit` (`adminRoutePaths.capabilities`) | sidebar: Platform › Capabilities (platform admins, SOC leads; read only for auditors) | NB-070, NB-076 `capabilities/` |

The paths keep `/admin/` although the sidebar group is now called Platform (ADR 0020 U5),
so bookmarks and the e2e specs keep working.
| `/roles/activations` (`roleRoutePaths.activations`) | top bar role switcher | LV-041 `roles/` |

## Convention: feature strings (i18n, NFR-14)

All UI text goes through the catalog. Shell strings live in `src/i18n/catalog/en.ts`.
A feature adds its own in `src/<feature>/messages.ts`; the registry merges them via
`import.meta.glob("../*/messages.ts")`.

```ts
// src/queues/messages.ts
import type { FeatureMessages } from "../i18n";

export const messages = {
  en: {
    "queues.title": "Queues",
    "queues.count.one": "{count} ticket",
    "queues.count.other": "{count} tickets",
  },
  // de, fr, it are optional and may only use keys that exist in en
} satisfies FeatureMessages;
```

```tsx
const t = useT();
t("queues.title");
t("queues.count", { count: 3 }); // plural form by Intl.PluralRules: "3 tickets"
```

- Every key starts with `<feature>.` (the folder name); duplicates, keys without an
  English source and unknown locales throw `I18nRegistryError`.
- `{name}` placeholders are filled from params; numbers are locale-formatted.
- A missing key renders the key itself in production and **throws in tests**, so a typo
  fails the test that renders it.
- Shared keys you can use: `capability.<capability>`, `entityKind.<kind>`, `common.*`.
- `src/i18n/coverage.test.tsx` scans every component for literal JSX text and literal
  `aria-label`, `placeholder`, `title` or `alt` values. It covers feature folders too.

## Decision provenance (SM-021)

Every score, assessment and verdict of a KNOTS Simple capability shows who produced it
with the shared `<DecisionProvenance decision={…} roles={…} />` from `src/decisions/`:
"Decided by KNOTS Simple UEBA, flow simple-ueba v3", the KNOTS default and why, failed
closed and why, or pending. Platform admins get a link to the flow version. It also has
the web texts of the platform findings (`decision.fallback.<reason>` through
`platformMessageKey`) and drops need-to-know factors from scores (`visibleScore`). See
`src/decisions/README.md`.

## Convention: entity views per kind

The entity drawer (`src/entities/`) shows the same sections for every entity: sources,
fields, provenance, actions and related entities. A feature can add a view for one or more
entity kinds without editing `entities/`: it adds `src/<feature>/entityViews.tsx`, which
`src/entities/views.tsx` discovers with `import.meta.glob("../*/entityViews.tsx")`.

```tsx
// src/inventory/entityViews.tsx
import type { EntityView } from "../entities";
import { InventoryEntityView } from "./ServiceEntityView";

export const entityViews: EntityView[] = [
  {
    kinds: ["service", "service_instance"],
    id: "inventory.service",
    component: InventoryEntityView,
  },
];
```

- The drawer renders every view whose `kinds` contain the entity's kind, between
  "Sources" and "Fields", on the entity page and in the overlay alike. `order` sorts the
  views (default 0, ties keep folder order).
- A view receives `{ entityId, kind, attributes, headingLevel }` (`EntityViewProps`).
  `headingLevel` is the drawer's section level (3 in the overlay, 2 on the entity page);
  use it for the view's own section headings so no level is skipped. Links inside the view
  are `EntityLink`s, which keep the drawer's back stack.
- Each view runs in its own error boundary: a view that throws shows "This part could not
  be displayed." and the rest of the drawer stays. A view loads its own data and shows its
  own error (NFR-12).
- Validated on first use by `collectEntityViews`: a module must export an `entityViews`
  array; each view needs a non-empty `id` unique across features, `kinds` from the
  contract's `EntityKind`, a component and a numeric `order` if any. Otherwise it throws
  `EntityViewRegistryError`.
- Keep `entityViews.tsx` small: the view component plus types from `../entities`. The
  registry imports the file eagerly, so it must not use `../entities` at module level.
  Strings of a view live in its own feature's `messages.ts`. Tests can pass their own
  views with `EntityViewsProvider`.

## Design tokens and CSS

- Use CSS modules (`Foo.module.css`) and only `var(--…)` tokens from
  `src/styles/tokens.css` for colours, spacing, radius, type, shadows and z-index. A test
  rejects hex, `rgb()` or `hsl()` colours in CSS modules.
- Light is the default; dark applies via `data-theme="dark"` on `<html>` or the OS
  preference when the theme select is on "System". Contrast for every token pairing
  is tested in `src/styles/tokens.test.ts` (4.5:1 text, 3:1 UI parts and focus).
- Palette: the Workstation tokens of ADR 0020 U1 (RD-002, `src/styles/README.md`); the
  active window's title bar is the KNOTS green. Token names did not change, so feature
  CSS keeps working.
- Focus: `:focus-visible` draws `--color-focus`; never remove outlines without it.
- `visuallyHidden` (`src/styles/classes.ts`) hides text visually but keeps it for
  screen readers.
- Layout: below `64rem` the sidebar becomes a drawer opened from the top bar, tested
  at 1280px and 400px.
- Fonts: Chivo, Atkinson Hyperlegible Next and Chivo Mono, with Inter for Greek and
  Cyrillic, all bundled from `@fontsource-variable/*`; no external font or CDN
  (`src/styles/README.md`).

## Using the API

Call the generated client through `callApi`, which validates the body with the
generated zod schema and throws `ApiError` (no response data in the message):

```ts
import { getTicket, schemas } from "@vibesoar/contracts-ts";
import { callApi } from "../shell/api";

const ticket = await callApi(getTicket(id, { signal }), schemas.GetTicketResponse);
```

`src/shell/queries.ts` has the shell's query options (`queuesQueryOptions`,
`searchQueryOptions`) to share the cache.

- **Expired session:** a query or mutation that answers `401 unauthenticated` sends the
  browser to `/api/v1/auth/login?returnTo=<current page>` (`src/shell/auth.ts`, wired in
  `main.tsx`), once per page load and never from `/api/v1/auth/*`. `mfa_required` and
  `step_up_required` stay with the feature that asked.
- **Query parameters are never null:** the contract describes optional query parameters
  as absent or set, so the generated client cannot send `"null"`. Leave a parameter
  out instead of passing `null`.

## Shell routes and frame

- The layout mounts `<EntityDrawerHost />` once, so `?entity=<id>` opens the entity
  drawer over any page (features never mount it).
- The sidebar is the topic sidebar (ADR 0020 U3, `src/shell/README.md`): Portal, My work,
  Compliance, the topics Detection and response, Network and firewall, Identity and
  Exposure with the team queues, and Platform. Groups fold, and the folded state is
  remembered. `buildMenu` (`src/home/menu.ts`) decides what a person may open;
  `groupSidebar` only regroups it. The create forms are behind **New ▾** in the top bar.
- The command palette (Ctrl K, ⌘K or `/`, `src/palette/`) lists the person's sidebar pages
  and what `GET /search` returns. It never approves, runs or changes anything.
- A `WorkItemLink` opens a linked work item in the side peek (`?peek=<id>`, beside the
  page; Escape returns). See `src/entities/README.md`.
- `/rules/<n>` (the `#88` references in markdown) looks the policy id up in
  `GET /firewall/rules` and replaces itself with that rule's entity page; several
  firewalls with the same number get a choice, none a "not visible" message.
- `@vibesoar/contracts-ts` declares `"sideEffects": false`, so the mock handlers and
  fixtures it also exports are tree-shaken out of production builds.

## Testing features

`src/shell/test/` is shared: `setup.ts` (Vitest setup, MSW server with the contract
fixtures, relative-URL fetch), `server.ts` (`server`, `apiUrl()` for overrides) and
`render.tsx`:

```tsx
const { user, router } = await renderApp("/queues/soc-l2");
server.use(http.get(apiUrl("/queues"), () => HttpResponse.json([...])));
```

`renderApp` renders the real shell with the discovered feature routes (or
`featureModules` you pass), a memory history and a no-retry query client.

## Security (NFR-01, NFR-11)

- `index.html` carries a strict CSP: `default-src 'none'`, scripts, styles, fonts,
  images and XHR from `'self'` only, no inline script or style, no eval, no frames,
  `base-uri 'none'`. `vite dev` relaxes it for HMR (inline preamble, websocket); the
  built `dist/index.html` keeps it exactly (tested). `frame-ancestors` cannot be set
  in a meta tag and must come from the HTTP header (VS-040).
- `build.assetsInlineLimit` is 0, so no `data:` URIs are needed.
- `src/shell/dist.test.ts` builds the app and fails on any absolute URL to another
  host in `dist/` (a short, reviewed allowlist covers identifiers such as XML
  namespaces), on inline scripts or styles, and on MSW or fixtures in the bundle.
- `src/shell/network.test.tsx` loads and uses the app in jsdom and asserts that every
  request is a same-origin `fetch` to `/api/v1/` (no XHR, beacon, WebSocket or SSE).
- Search results and all API text are rendered as text, never as HTML.

## Accessibility

Target: Lighthouse accessibility score of at least 90. Lighthouse is not part of the
offline toolchain, so **run it manually** before a release:

```sh
pnpm --filter @vibesoar/web build && pnpm --filter @vibesoar/web preview
# Chrome DevTools > Lighthouse > Accessibility, desktop and mobile, on http://127.0.0.1:4173
```

The automated stand-ins run with every `make test`:

- `src/shell/a11y.test.tsx`: document language, title, zoomable viewport; one banner,
  navigation, search and main landmark; accessible names for every button, link,
  combobox and landmark; labels for every control; decorative icons hidden; unique ids
  and valid id references; lists contain only list items; one `h1` and no skipped
  heading levels; no positive `tabindex`; tab order (skip link, menu, brand, search,
  theme, navigation); the skip link moves focus to the main area. Every check runs once
  in the light and once in the dark theme.
- `src/styles/tokens.test.ts`: colour contrast for both themes, focus ring, reduced motion.
- `src/shell/search.test.tsx`: the WAI-ARIA combobox (arrow keys, Enter, Escape,
  `aria-activedescendant`, live region announcements, `/` and Ctrl+K shortcuts).
