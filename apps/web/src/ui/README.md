# UI kit: windows, page header, badges, tabs, tables, buttons

The Workstation components of ADR 0020 (U1 to U3), built in RD-004. Every page of the
redesign uses them; only this folder defines them. A page that needs a variant asks for
it under "Contract change needed" instead of copying the CSS.

```tsx
import { Window, PageHeader, Severity, Tabs, DataTable, Button } from "../ui";
```

- Colours, bevels and metrics come from `src/styles` (RD-002): the kit uses the global
  classes `windowFace`, `bevelRaised`, `bevelWell`, `titlebar`, `titlebarActive`,
  `bevelButton`, `mono` and `visuallyHidden`, and tokens only.
- The kit's own words (control names, "Breadcrumb", "Browse the list", severity and
  classification names, SLA sentences) are in `messages.ts` (`ui.*`). Everything a caller
  passes (titles, labels) is already translated.
- Status never depends on colour alone: a dot plus the word, a named pill, a square plus
  the layer name, ▲ plus words.

## Window

A `section` labelled by its title (or by `labelledBy`): bevelled frame, a 22 px title bar with the icon, the
bold title, an optional note and the controls, and the content in a sunken well.

```tsx
<Window id="home.my-queue" title={t("home.queue.title")} icon="queue"
        note={t("home.queue.sorted")} initiallyActive>
  <DataTable …/>
</Window>
```

| Prop | Default | Meaning |
|---|---|---|
| `id` | required | Stable key of the remembered state: lower case, dots and dashes (`home.reporting-clocks`). Never a work item id or any record value (NFR-07); an id outside that pattern is remembered for the page only. Unique per page; prefix it with the page (`ticket.summary`) |
| `title` | required | Names the section, the heading and every control |
| `titleId` | generated | The heading's id, when something needs a stable one (`ticket-context-heading`) |
| `labelledBy` | the title | The id of another element that names the section instead, e.g. a wizard's current step heading inside the window. The heading and the controls keep the title |
| `icon` | required | `queue`, `list`, `clock`, `history`, `handover`, `summary`, `context`, `activity`, `steps`, `reporting`, `key`, `layers`, `chart`, `rule`, `alert`, `code`, `seal`, `plug`, `decide` (`WINDOW_ICONS`) |
| `note` | none | Short text at the right of the bar, hidden below 40 rem |
| `controls` | `["collapse", "open"]` | `[]` for none (a modal palette window) |
| `hideable` | `false` | Adds `×`. Only Home's side windows (ADR 0020 U2). A window that is not hideable is never hidden, whatever storage says |
| `onHide` | none | Called after hiding; move focus there (e.g. to "Show hidden windows") |
| `actions`, `actionsPlacement` | none, `"toolbar"` | Buttons in a row at the top of the well, or `"titlebar"` |
| `headingLevel` | `2` | `3` for a window inside a window |
| `initiallyActive` | `false` | Starts green when no window is active yet |
| `flush` | `false` | No padding in the well (a strip, a full-bleed table) |
| `className` | none | Placement in the page's grid |

Behaviour:

- **Active.** The window that holds focus or was clicked last has the solid green bar; one
  per page. Without a provider all windows share one group, so pages need nothing. A
  `<WindowGroup>` gives a surface its own active window (a modal palette, a test).
- **Collapse `_`.** `aria-expanded`, `aria-controls` the well. Names: "Collapse {title}",
  "Expand {title}".
- **Open over the page `□`.** `aria-pressed`; the window covers the measured box of the
  closest `main` (inset 8 px, below the sidebar drawer) and scrolls inside. Focus stays on
  the control, now "Restore {title}". Escape anywhere in the window restores it. Opening
  one window restores any other.
- **Hide `×`.** "Hide {title} from Home". The window renders nothing until shown again.
- **Remembered.** Collapsed and hidden are stored as `knots.window.<id>` =
  `{"collapsed":…,"hidden":…}` in `localStorage`, inside try/catch; with storage blocked
  they last for the page. Open-over-the-page is never remembered.

A stable heading id, and a wizard window named by its current step:

```tsx
<Window id="ticket.context" title={t("ticket.context.title")} icon="context"
        titleId="ticket-context-heading">…</Window>
<Window id="portal.wizard" title={t("portal.wizard.title")} icon="steps" labelledBy="wizard-step">
  <h3 id="wizard-step" ref={stepRef} tabIndex={-1}>{t("portal.wizard.step", { … })}</h3>
</Window>
```

"Show hidden windows" on Home:

```tsx
const SIDE = ["home.reporting-clocks", "home.latest-handover", "home.recently-opened"];
const { hidden, showAll } = useHiddenWindows(SIDE);
{hidden.length > 0 ? <Button onClick={showAll}>{t("home.showHidden")}</Button> : null}
```

`readWindowFlags(id)` and `setWindowFlags(id, change)` read and set the same state outside
React.

## PageHeader, Breadcrumbs, Browse

```tsx
<PageHeader
  breadcrumbs={[
    { label: t("shell.topic.detection_response") },
    { label: queue.name, href: `/queues/${queue.id}` },
    { label: ticket.id, mono: true },
  ]}
  browse={<Browse position={browsePosition(ticket.id)} hrefFor={(id) => `/tickets/${id}`}
                  keyShortcuts={{ previous: "[", next: "]" }} />}
  chips={<><span className={mono}>{ticket.id}</span><Classification value={ticket.classification} /></>}
  title={ticket.title}
  actions={<Button variant="primary">{t("ticket.workflow.next")}</Button>}
  description={t("…")}
/>
```

Moving focus to the title (after a submit, a confirmation step):

```tsx
const titleRef = useRef<HTMLHeadingElement>(null);
useEffect(() => titleRef.current?.focus(), [step]);
<PageHeader title={t("portal.confirmation.title")} titleId="page-title" titleRef={titleRef} />
```

- The title is the page's only `h1`. `children` holds anything else of the header.
- The header is a `div` with `data-page-header`, not a `<header>`: the app's top bar stays
  the only banner landmark, also for Testing Library in jsdom (`getAllByRole("banner")`).
  Tests find it with `[data-page-header]`.
- `titleId` sets the h1's id. `titleRef` gives the page the h1 and adds `tabIndex={-1}`,
  so focus can move there without the title entering the tab order.
- `Breadcrumbs` is a navigation named "Breadcrumb". The last item is the current page:
  text with `aria-current="page"`. An item without `href` is a heading without a page.
- `Browse` takes the list context of `src/shell/browse.ts` (`browsePosition(id)`) and
  renders nothing without one. It keeps the names `e2e/tests/03-live.spec.ts` uses: the
  navigation "Browse the list", "← {list}", "{position} of {total}", and the links
  "Previous" and "Next" (disabled text at the ends). The `[` `]` shortcuts stay the
  page's own (`useShortcuts`); `keyShortcuts` only announces them.
- Every link goes through `InAppLink`: the href must be a same-origin absolute path
  (`sameOriginPath`), otherwise it renders as text; inside the router a plain click or
  Enter navigates without a reload.

## Badges

```tsx
<Chip>Incident</Chip>
<Chip tone="danger">FINMA full report overdue</Chip>
<Chip shape="box" mono>alerts</Chip>
<Chip shape="box" mono dashed>3 newer in TEST</Chip>
<Severity level="high" />                     // ● High
<Severity level="high" label={t("…riskHigh")} /> // the dot with your own words
<Classification value="cid" />                // Client data
<Layer layer="bronze" />                      // ■ Bronze (pill); bare for a sub-heading
<SlaClock dueAt={clock.dueAt} metAt={clock.metAt} breached={clock.breached} now={now} />
<Warning>{t("…degraded")}</Warning>          // ▲ Degraded
```

- `Chip` tones: `neutral`, `accent`, `success`, `warning`, `danger`, `info`; shapes
  `pill`, `box`. A chip's fill is its ink at 10 % over the well, so it reads the same on
  the well, the face and the page (contrast tested in `badges.test.tsx`).
- `SlaClock` shows "0 h 42", "5 h 05", "2 d", "−1 h 10" or "met" in mono and says the
  state in a sentence for screen readers ("SLA at risk, due in 0 h 42"). At risk is due
  within 60 minutes (`atRiskMinutes` to change it), with a small ▲. A page that already
  summarised its clocks passes `state`. `slaClockState()` and `formatSlaSpan()` are the
  same logic as pure functions.
- `SlaClock` and `Warning` have no fill: use them on the well or the face.

## Tabs

```tsx
<Window id="ticket.context" title={t("ticket.context.title")} icon="context" note={t("…")}>
  <Tabs label={t("ticket.context.title")} inWindow selected={tab} onSelect={setTab}
        tabs={[{ id: "overview", label: t("ticket.tab.overview"), panel: <Overview /> },
               { id: "endpoint", label: t("ticket.tab.endpoint"), count: 1, keyShortcuts: "2",
                 mark: <StatusDot />, panel: <Endpoint /> }]} />
</Window>
```

WAI-ARIA tabs: arrows, Home and End move and select; Tab goes into the panel. Controlled
(`selected`) or not (`defaultSelected`). Every panel stays mounted. The strip scrolls
sideways inside its window instead of cutting tabs off; `inWindow` puts it flush with the
well's edges on the face colour. `idPrefix` fixes the DOM ids (`<prefix>-tab-<id>`,
`<prefix>-panel-<id>`) when a page or a test needs them.

## DataTable

```tsx
<DataTable label={t("queues.table.caption", { queue: queue.name })} stack>
  <thead><tr><th scope="col">{t("…id")}</th><th scope="col" data-align="end">{t("…items")}</th></tr></thead>
  <tbody>
    <tr data-selected={id === remembered || undefined}>
      <td data-label={t("…id")}><a href={…} className={mono}>{id}</a></td>
      <td data-align="end">12,400</td>
    </tr>
  </tbody>
</DataTable>
```

A named region (the label, also the table's caption, visually hidden unless
`showCaption`) that a keyboard can reach and that scrolls sideways: the last column is
never cut off. The box is `position: relative`, so the visually hidden caption and any
visually hidden header cells (absolutely positioned) stay inside it and never widen or
lengthen the document.

`tableProps` passes attributes to the `<table>` itself, after the kit's own (`data-density`),
so they win; a `className` is added to the kit's class:

```tsx
<DataTable label={caption} tableProps={{ "aria-describedby": "queue-sort-note",
                                         "aria-busy": isFetching, "data-view": "compact" }}>
``` Headers are raised face cells; rows about 32 px (`density="tight"` for
small windows). `data-align="end"` right-aligns numbers in mono; `data-selected="true"`
marks the remembered row with the green edge. With `stack`, below 40 rem each row
becomes a card and every cell shows its `data-label`.

## Button

```tsx
<Button variant="primary" onClick={…}>{t("…moveToEradication")}</Button>
<Button size="small" pressed={view === "soc-l2"} onClick={…}>{label}</Button>
<a href="/approvals" className={buttonClassName()}>{t("…openApprovals")}</a>
```

Raised, presses in for 80 ms on click (off with reduced motion), `type="button"` by
default. `pressed` sets `aria-pressed` and shows a toggled view in green. Disabled buttons
are dashed. `buttonClassName(variant, size)` gives a link the same look.

## Tests and the gallery

- `Window.test.tsx`: controls, names, keyboard, active window, open over the page and
  Escape, hide only when allowed, the remembered state across a reload and with storage
  that throws.
- `PageHeader.test.tsx`, `badges.test.tsx`, `Tabs.test.tsx`: the other components (one
  banner only, the title ref, `tableProps`); the contrast of the derived fills in both themes.
- `a11y.test.tsx`: the app's offline accessibility checks (the stand-in for axe in this
  repository) over every component, light and dark.
- `test/Gallery.tsx` renders every component with the demo world's fictional data. In
  `vite dev` it is served at `/src/ui/test/gallery/index.html?theme=light|dark` (not a
  route, not in the build); the RD-004 screenshots in `var/screens/RD-004/` come from it.
