from typing import Final

from knots.lint import Severity
from knots.lint.catalog import CatalogBlock, CatalogEntry

from vibesoar_lint import boundaries, camel, outbox, private_scan, sast, urls
from vibesoar_lint.findings import RuleText

ORIGIN: Final = "AN-076, the prose rules of CLAUDE.md become checks (Wave A8)"
SOURCE: Final = "AN-076"
WEB_APP: Final = "apps/web/src, except tests (`*.test.ts(x)`, `test/`) and the MSW dev handlers"
PYTHON: Final = "Python:"
TYPESCRIPT: Final = "TypeScript:"
SHELL: Final = "Shell:"
MARKDOWN: Final = "Markdown:"

UI_STRINGS: Final = RuleText(
    id="VL-2",
    title="A UI string outside the i18n catalog",
    fix=(
        "Put the text in the i18n catalog (apps/web/src/i18n/catalog/en.ts) under a key of "
        'your area and render it with `const t = useT();` and `{t("<area>.<key>")}`, also in '
        '`aria-label={t("…")}`, `title`, `placeholder` and `alt`; values go in as parameters, '
        '`t("<key>", { count })`.'
    ),
    example="apps/web/src/findings/FindingPanel.tsx",
)
ABSOLUTE_URLS: Final = RuleText(
    id="VL-3",
    title="An absolute URL in the web app",
    fix=(
        "Call the API through @vibesoar/contracts-ts and serve every asset from the app's own "
        "origin (bundled by Vite, a relative path such as `/assets/…`); a URL of another system "
        "is configuration of a connector on the server, never a literal in the web app."
    ),
    example="apps/web/src/shell/auth.ts",
)
THROUGH_THE_CONTRACT: Final = RuleText(
    id="VL-6",
    title="The web app talks to the API around contracts-ts",
    fix=(
        "Call the generated client of @vibesoar/contracts-ts (its hooks and functions, and "
        "`get<Operation>Url(...)` for a link), imported from the package root; a new endpoint "
        "goes into packages/contracts first and is generated."
    ),
    example="apps/web/src/activity/attachments.ts",
)
GENERATED_CODE: Final = RuleText(
    id="VL-9",
    title="Generated code edited by hand",
    fix=(
        "Change the Pydantic models or routes in packages/contracts, then run "
        "`pnpm --filter @vibesoar/contracts-ts generate`, which exports openapi.json and the "
        "fixtures and regenerates src/generated with orval and prettier; commit what it writes."
    ),
    example="packages/contracts-ts/src/generated.test.ts",
)
SANITIZED_HTML_TS: Final = (
    "Render text, or reuse `MarkdownHtml`, the one component that assigns HTML after its "
    "DOMPurify pass; the same check is the Semgrep rule "
    "`vibesoar-inner-html-outside-the-sanitizing-component` in CI."
)
GENERATED_CHECKS: Final = (
    "packages/contracts-ts/src/generated.test.ts",
    "packages/contracts/tests/test_openapi.py",
)
ALLOWED_API_PATHS: Final = {
    "apps/web/src/shell/auth.ts": ("/api/v1/auth/login", "/api/v1/auth/", "/api/v1/auth/step-up"),
    "apps/web/src/shell/signOut.ts": ("/api/v1/auth/logout",),
}


def entry(
    rule: RuleText,
    applies_to: str,
    why: str,
    bad: tuple[CatalogBlock, ...],
    good: tuple[CatalogBlock, ...],
) -> CatalogEntry:
    return CatalogEntry(
        id=rule.id,
        severity=Severity.BLOCKING,
        title=rule.title,
        applies_to=applies_to,
        origin=ORIGIN,
        source=SOURCE,
        example=rule.example,
        why=why,
        fix=rule.fix,
        bad=bad,
        good=good,
    )


BAD_UI_STRINGS: Final = """export function SaveButton() {
  return <button title="Save the ticket">Save</button>;
}
"""
GOOD_UI_STRINGS: Final = """export function SaveButton() {
  const t = useT();
  return (
    <button title={t("ticket.save.hint")}>
      <span aria-hidden="true">·</span> {t("ticket.save")}
    </button>
  );
}
"""
VL_2: Final = entry(
    UI_STRINGS,
    WEB_APP,
    "CLAUDE.md: new UI strings go through the i18n catalog (NFR-14: English in the demo, the "
    "catalog ready for German, French and Italian). The rule reads JSX text, a string "
    "rendered as a child, and the attributes people read: `title`, `placeholder`, `alt` and "
    "the ARIA attributes that hold text (`aria-label`, `aria-description`, "
    "`aria-roledescription`, `aria-placeholder`, `aria-valuetext`, `aria-braillelabel`, "
    "`aria-brailleroledescription`). ARIA attributes that hold a token or an id "
    "(`aria-hidden`, `aria-live`, `aria-labelledby`, ...) and every other attribute "
    "(`className`, `role`, `data-*`) are not text, and a string without a letter (`·`, `/`) "
    "needs no translation. Tests and the MSW dev handlers are left out by the ESLint "
    "configuration (`eslint.config.js`), never by a suppression on a line.",
    (CatalogBlock(TYPESCRIPT, "tsx", BAD_UI_STRINGS),),
    (CatalogBlock(TYPESCRIPT, "tsx", GOOD_UI_STRINGS),),
)

BAD_ABSOLUTE_URLS: Final = """export const FONT = "https://fonts.example/inter.woff2";
export const loadScript = () => import("https://cdn.example/widget.js");
"""
GOOD_ABSOLUTE_URLS: Final = """export const LOGO = "/assets/logo.svg";
export const loginUrl = (returnTo: string) => `/login?returnTo=${encodeURIComponent(returnTo)}`;
"""
VL_3: Final = entry(
    ABSOLUTE_URLS,
    WEB_APP,
    "NFR-01: KNOTS runs self-hosted and air-gapped, with no runtime call to a SaaS or a CDN, "
    "fonts and assets bundled. The rule refuses every string or template part with an "
    "absolute `http(s)://` or `ws(s)://` URL with a host, or a protocol-relative `//host`, "
    "anywhere in the web app's code: in `fetch`, `src` and `href`, and also in `new URL`, a "
    "`WebSocket` or a dynamic import. The allowed places are outside its files: the Vite "
    "configuration (`apps/web/vite.config.ts`), the tests that build fake origins "
    "(`*.test.ts(x)`, `test/`) and the MSW mock world (`devHandlers.ts`).",
    (CatalogBlock(TYPESCRIPT, "ts", BAD_ABSOLUTE_URLS),),
    (CatalogBlock(TYPESCRIPT, "ts", GOOD_ABSOLUTE_URLS),),
)

BAD_PYTHON_URLS: Final = """SOC_PORTAL: Final = "https://portal.soc.example/api"


async def push(client: httpx.AsyncClient, feed: str) -> httpx.Response:
    return await client.post(f"https://intel.example/feeds/{feed}")
"""
GOOD_PYTHON_URLS: Final = """class IntelSettings(BaseSettings):
    portal_url: AnyHttpUrl


async def push(client: httpx.AsyncClient, settings: IntelSettings, feed: str) -> httpx.Response:
    return await client.post(f"{settings.portal_url}/feeds/{feed}")
"""
VL_4: Final = entry(
    urls.RULE,
    "apps/api/src and apps/worker/src",
    "NFR-01 and NFR-02: nothing leaves without an explicit, configured connector. A string "
    "constant (not a docstring) with an absolute `http(s)://` or `ws(s)://` URL and a literal "
    "host is refused; an f-string whose host comes from configuration "
    '(`f"https://{settings.host}/..."`) passes. The allowed places: the connector SDK '
    "(`packages/connector-sdk/`) and the mock world (`packages/connectors-mock/`, "
    "`scripts/demo_connectors/`) lie outside the rule's folders, and so do the tests that "
    "build fake origins; inside them, "
    + "; ".join(f"`{path}` ({reason})" for path, reason in urls.ALLOWED.items())
    + ".",
    (CatalogBlock(PYTHON, "python", BAD_PYTHON_URLS),),
    (CatalogBlock(PYTHON, "python", GOOD_PYTHON_URLS),),
)

BAD_BOUNDARIES: Final = """import subprocess

from vibesoar_policy.engine import RULES
from vibesoar_worker.kernels import runtime
"""
GOOD_BOUNDARIES: Final = """from vibesoar_policy import active_policy

from vibesoar_api.kernel.queue import defer_with_procrastinate


def rules_now() -> object:
    return active_policy().rules
"""
VL_5: Final = entry(
    boundaries.RULE,
    "apps/, packages/connectors-mock, the lint engine of knots-sdk",
    "The architecture's boundaries, each with its origin: "
    "the API never imports the sandbox, a kernel, the notebook harness or the worker, and "
    "never starts a process (ADR 0018 K4, ND6); only the kernel package's entry point and "
    "the notebook connector import the kernel host (NB-021); apps read the policy through "
    "`active_policy()`, never a rule table, and source modules never import `BASELINE` "
    "(CF-012, before a grep in `make lint-bans`); the mock connectors import no network "
    "library (NFR-01, NFR-02); the lint engine does no I/O and imports the standard "
    "library and the SDK only (AN-070, AN-073). Each boundary names files it expects, so a "
    "moved folder fails the rule instead of passing it empty. The rule replaces the AST "
    "tests that checked the same imports.",
    (CatalogBlock(f"{PYTHON} in apps/api/src", "python", BAD_BOUNDARIES),),
    (CatalogBlock(f"{PYTHON} in apps/api/src", "python", GOOD_BOUNDARIES),),
)

BAD_WEB_API: Final = """export const ticket = (id: string) =>
  fetch(`/api/v1/tickets/${id}`).then((answer) => answer.json());
"""
GOOD_WEB_API: Final = """import { getGetAttachmentUrl, getTicket } from "@vibesoar/contracts-ts";

export const ticket = (id: string) => getTicket(id);
export const download = (ticketId: string, attachmentId: string) =>
  getGetAttachmentUrl(encodeURIComponent(ticketId), encodeURIComponent(attachmentId));
"""
VL_6: Final = entry(
    THROUGH_THE_CONTRACT,
    WEB_APP,
    "The contract in packages/contracts is the source of truth; the web app validates every "
    "answer with the generated zod schemas. The rule refuses a direct `fetch`, "
    "`XMLHttpRequest`, `EventSource`, `WebSocket` or `sendBeacon`, an HTTP library, a deep "
    "import into contracts-ts, and an `/api/` path written by hand. The browser navigations "
    "of the OIDC login, which are not contract routes, are the only allowed paths, by "
    "exact literal: "
    + "; ".join(
        f"`{path}`: " + ", ".join(f"`{literal}`" for literal in literals)
        for path, literals in ALLOWED_API_PATHS.items()
    )
    + ".",
    (CatalogBlock(TYPESCRIPT, "ts", BAD_WEB_API),),
    (CatalogBlock(TYPESCRIPT, "ts", GOOD_WEB_API),),
)

BAD_CAMEL: Final = """class Sighting(BaseModel):
    first_seen: AwareDatetime


class RuleHits(ContractModel):
    hits_90d: int = Field(alias="hits_90d")
"""
GOOD_CAMEL: Final = """class Sighting(ContractModel):
    first_seen: AwareDatetime
    hits_90d: int = Field(alias="hits90d")
"""
VL_7: Final = entry(
    camel.RULE,
    "packages/contracts/src",
    "CLAUDE.md: JSON fields are camelCase, Python attributes snake_case. Every Pydantic "
    "model of the contracts reaches an `alias_generator=to_camel` through its bases, no "
    "base switches it off, and every explicit alias is a camelCase literal. One external "
    "wire format is exempt: "
    + "; ".join(f"`{name}` ({reason})" for name, reason in camel.EXTERNAL_WIRE_FORMATS.items())
    + ". The exemption is itself checked: it holds only while no route of "
    "`vibesoar_contracts.routes` names such a model and no camelCase model nests one.",
    (CatalogBlock(f"{PYTHON} in packages/contracts/src", "python", BAD_CAMEL),),
    (CatalogBlock(f"{PYTHON} in packages/contracts/src", "python", GOOD_CAMEL),),
)

BAD_OUTBOX: Final = """@contract_route(router, "closeWidget")
async def close_widget(session: SessionDep, widget_id: str) -> Widget:
    row = await load_widget(session, widget_id)
    row.state = "closed"
    return to_contract(row)
"""
GOOD_OUTBOX: Final = """@contract_route(router, "closeWidget")
async def close_widget(session: SessionDep, principal: PrincipalDep, widget_id: str) -> Widget:
    row = await load_widget(session, widget_id)
    row.state = "closed"
    emit(
        session,
        event_type="widget.closed",
        aggregate_type="widget",
        aggregate_id=widget_id,
        actor_id=principal.user_id,
    )
    return to_contract(row)
"""
VL_8: Final = entry(
    outbox.RULE,
    "the contract routes (packages/contracts) and their handlers in apps/api/src",
    "CLAUDE.md: every mutating endpoint writes one audit record and one activity entry; "
    "both come from the domain event in the outbox. For every route of "
    "`vibesoar_contracts.routes` that is not a GET, the rule finds its handler (the "
    "decorator that names the operation id) and follows the calls through the API and the "
    "packages to a construction of `OutboxEvent`. AN-066's sweep proves at run time that "
    "the route commits before it answers; this check proves the event is there. The "
    "routes that change nothing are listed with their reason: "
    + "; ".join(f"`{name}` ({reason})" for name, reason in outbox.READ_ONLY_ROUTES.items())
    + ". The list cannot hide a change: a listed route that reaches an `OutboxEvent` or a "
    "database write the AST can see (`session.add`, `add_all`, `merge`, `delete`, a "
    "SQLAlchemy `insert`, `update` or `delete`, an `INSERT`, `UPDATE` or `DELETE` in "
    "`text()`) is refused, and so is a listed name that is no changing route.",
    (CatalogBlock(f"{PYTHON} in apps/api/src", "python", BAD_OUTBOX),),
    (CatalogBlock(f"{PYTHON} in apps/api/src", "python", GOOD_OUTBOX),),
)

BAD_GENERATED: Final = """export const getTicketUrl = (ticketId: string) => {
  return `/api/v1/tickets/${ticketId}?debug=1`;
};
"""
GOOD_GENERATED: Final = """pnpm --filter @vibesoar/contracts-ts generate
"""
VL_9: Final = entry(
    GENERATED_CODE,
    "packages/contracts-ts/src/generated, packages/contracts/openapi.json",
    "CLAUDE.md: the TypeScript client, zod schemas and MSW mocks are generated from the "
    "contract by orval and never edited by hand. The rule is the existing tests: "
    + " and ".join(f"`{path}`" for path in GENERATED_CHECKS)
    + " regenerate into a scratch folder and fail when the committed files differ "
    "(`make test`, part of `make check`).",
    (
        CatalogBlock(
            f"{TYPESCRIPT} a hand edit in src/generated/client/index.ts", "ts", BAD_GENERATED
        ),
    ),
    (CatalogBlock(SHELL, "sh", GOOD_GENERATED),),
)

BAD_SAST_PYTHON: Final = """async def ticket(session: AsyncSession, ticket_id: str) -> Row:
    found = await session.execute(text(f"SELECT * FROM tickets WHERE id = '{ticket_id}'"))
    return found.one()


def directory() -> httpx.AsyncClient:
    return httpx.AsyncClient(verify=False)
"""
GOOD_SAST_PYTHON: Final = """async def ticket(session: AsyncSession, ticket_id: str) -> Row:
    found = await session.execute(text("SELECT * FROM tickets WHERE id = :id"), {"id": ticket_id})
    return found.one()


def directory(settings: DirectorySettings) -> httpx.AsyncClient:
    return httpx.AsyncClient(verify=settings.ca_bundle)
"""
BAD_SAST_TS: Final = """export function show(element: HTMLElement, html: string): void {
  element.innerHTML = html;
}
"""
GOOD_SAST_TS: Final = """export function Comment({ html }: { html: string }) {
  return <MarkdownHtml html={html} />;
}
"""
VL_10: Final = entry(
    sast.RULE,
    "Python and TypeScript outside tests (`tests/`, `test/`, `*.test.ts(x)`), as Semgrep scans",
    "The three project rules of Semgrep (`semgrep.yml`), run offline in `make check` with no "
    "tool beyond the repository, while CI keeps running Semgrep with the same three rules "
    "and the registry packs: "
    + "; ".join(f"`{name}` ({where})" for name, where in sast.SEMGREP_RULES.items())
    + ". A test keeps the list equal to the rule ids of `semgrep.yml`. An f-string or `+` "
    "made only of literals and module constants (`APP_ROLE`, `_COLUMNS`) is constant SQL "
    "and passes; any other value in SQL text is refused. The migrations are left out, as "
    "in Semgrep, because they interpolate only module constants.",
    (
        CatalogBlock(PYTHON, "python", BAD_SAST_PYTHON),
        CatalogBlock(TYPESCRIPT, "ts", BAD_SAST_TS),
    ),
    (
        CatalogBlock(PYTHON, "python", GOOD_SAST_PYTHON),
        CatalogBlock(TYPESCRIPT, "tsx", GOOD_SAST_TS),
    ),
)

BAD_PRIVATE: Final = """Deploy: `git push deploy@198.51.100.23:knots.git main`, then
`ssh deploy@198.51.100.23` and open https://soc-test.lab.example through 198.51.100.40.
Questions to Rosalind Quentin.
"""
GOOD_PRIVATE: Final = """Deploy: push main to the test host's bare repository
(`KNOTS_SITE_TEST_REMOTE` in `infra/site/site.env`), then ssh to the test host
(`KNOTS_SITE_REMOTE_USER` at `KNOTS_SITE_TEST_ADDRESS`) and open its public name through
the proxy (`KNOTS_SITE_PROXY`).
Questions to the owner.
"""
PRIVATE_SITE_EXAMPLE: Final = """KNOTS_SITE_TEST_REMOTE=deploy@198.51.100.23:knots.git
KNOTS_SITE_TEST_ADDRESS=198.51.100.23
KNOTS_SITE_TEST_HOSTNAME=soc-test.lab.example
KNOTS_SITE_PROXY=198.51.100.40
"""
"""The site file of the catalog's bad example, so its test finds what the example shows."""
PRIVATE_WORDS_EXAMPLE: Final = "Rosalind Quentin\n"
"""The deny list of the catalog's bad example."""
VL_11: Final = CatalogEntry(
    id=private_scan.RULE.id,
    severity=Severity.BLOCKING,
    title=private_scan.RULE.title,
    applies_to=(
        "every file git would publish (tracked, and untracked but not ignored): its content, "
        "its path and a symlink's target"
    ),
    origin=(
        "OS-003, wave OS: KNOTS is published as open source (the owner's decision of 2026-11-28)"
    ),
    source="OS-003",
    example=private_scan.RULE.example,
    why=(
        "KNOTS is published with a fresh history, so the tracked tree must hold nothing of the "
        "owner's own installation: IP addresses, host names, the domain, user names, real "
        "names, email addresses, the proxy. The values come from two untracked, git-ignored "
        "files of `infra/site/` (mode 0600): every value of `site.env` (OS-002, read through "
        "`scripts/homelab/site_file.py`; a list key such as `KNOTS_SITE_LOCAL_USERS` split at "
        "its commas, and every address inside `KNOTS_SITE_LAN_RANGE`; the keys the owner names in "
        "`KNOTS_SITE_PUBLIC_KEYS` hold values made public on purpose and are skipped, the "
        "same skip as OS-002's check) and every line of "
        "`private-words.txt`, the deny list of names, emails and words the owner never wants "
        "published. A value matches as a whole word, ignoring case; a letter, digit or `_` "
        "beside it makes it part of another word. A value the owner left equal to the "
        "example's documentation placeholder (a documentation address, a `.example` name) is "
        "public and skipped. The finding names the file, the line and the key or the deny "
        "list's line, never the value. Without a site file the deny list alone is used; with "
        "neither the rule says so and passes, because a stranger's checkout holds nothing "
        "private. OS-006's export runs it on the exported tree: "
        "`vs-repo-lint --root <export> --site-dir <checkout>/infra/site private`."
    ),
    fix=private_scan.RULE.fix,
    bad=(CatalogBlock(MARKDOWN, "markdown", BAD_PRIVATE),),
    good=(CatalogBlock(MARKDOWN, "markdown", GOOD_PRIVATE),),
)

RULE_ENTRIES: Final = (VL_2, VL_3, VL_4, VL_5, VL_6, VL_7, VL_8, VL_9, VL_10, VL_11)
