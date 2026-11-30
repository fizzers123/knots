# ADR 0010: KNOTS rebrand of the product surface, internal identifiers kept

- Status: accepted
- Date: 2026-10-30
- Decided in: `docs/history/knots/KNOTS_BACKLOG.md`, decisions D1, D2 and D6
- Implemented in: KN-010 (rebrand), KN-001 (logo and glossary). The internal rename is KN-090, not part of the K waves

## Context

The demo was built as VibeSOAR. It has outgrown the name: besides orchestration it now covers ticketing, firewall policy, identity requests, compliance reporting and, with KNOTS, a staff portal, an inventory and notebook flows for the data flow. "SOAR" undersells that, and "vibe" reads as informal to a bank's CISO office, internal audit and the regulator, who see the product name in reports and evidence.

The old name is also in many internal places: Python packages (`vibesoar_api`, `vibesoar_db`, …), environment variables (`VIBESOAR_*`), the database name `vibesoar`, the Keycloak realm `vibesoar`, Procrastinate task names (`vibesoar.actions.execute_run`), the system actor `vibesoar`, metric names and the CLIs (`vs-db`, `vs-audit`). Some of them are part of the hash-chained audit trail (NFR-06): actor IDs in past audit records can never change without breaking the chain.

## Decision

The product is called **KNOTS**, always in capitals. Tagline: "One platform. Every security process. Connected." Backronym, for slides only: "Knits all Operations Together in Security". The logo is the knot with two loops and five nodes (`apps/web/public/brand/`).

**Everything a person sees is renamed:**

- the web app: name, logo, favicon, page titles, the colours (teal on dark green, with a light theme of the same hue)
- the Keycloak login page (a bundled theme, no external fonts) and the realm's display name "KNOTS"
- the docs, `README.md` and the demo script
- display names shown to people, for example the system actor's name in the activity feed
- the terms from `docs/glossary.md`. The UI says **work item** where the code says `Ticket`, and **team** where the code says `AssignmentGroup`

**Internal identifiers stay as they are:** package and module names, environment variables, the database name, the realm ID, queue and task names, actor IDs, metric names, cookie names and the CLIs. The UI text comes from the i18n catalog, so the product name is one catalog entry and not spread through the code.

## Consequences

- No existing setup breaks: `.env` files, databases, Keycloak imports, Prometheus dashboards and alert rules keep working, and `vs-audit verify` still verifies the existing chain.
- Two names coexist. Developers read `vibesoar` in code and logs, users read KNOTS. The glossary has a code-name column for this, and every README that mentions both explains it once.
- A few internal names stay visible to people who look closely: the realm ID in the login URL (`/realms/vibesoar/…`), metric names for operators, and actor IDs in audit exports. This is accepted until KN-090.
- KN-010 adds a test that greps the built web app, the login theme and the docs for a visible "VibeSOAR", so the old name does not come back.
- The name KNOTS has not been checked for trademarks. That check is needed before anyone uses the name outside the demo.

## Alternatives considered

- **Rename everything now**, packages, variables, database and realm included. Rejected for the K waves: it touches every module at once, breaks every developer and demo setup, needs a data migration for the database and the realm, and cannot rewrite actor IDs in the audit chain anyway. It is planned as KN-090 with a migration guide.
- **Keep the name VibeSOAR.** Rejected: the name describes a smaller product and does not suit the audience.
- **An alias layer** that accepts both names (for example `KNOTS_*` and `VIBESOAR_*` variables). Deferred to KN-090: it is the likely way to do the internal rename without a hard cut.
