# Command palette (`src/palette/`, RD-010)

The palette of ADR 0020 U3. It fills the shell's slot (`src/shell/palette.tsx`) by
exporting `palette` from `palette.tsx`; the shell discovers it at build time. With it, the
top bar's search field is the button "Search or jump to" (`aria-keyshortcuts="Control+K
Meta+K"`), Ctrl K / ⌘K (and `/` outside fields) opens it from anywhere, and focus returns where it was on close.
Features open it with `usePalette().open()` (from `src/shell/palette`).

| File                 | Does                                                                                     |
| -------------------- | ---------------------------------------------------------------------------------------- |
| `palette.tsx`        | The slot export: `palette = CommandPalette`                                              |
| `CommandPalette.tsx` | The modal dialog: one Workstation window, a combobox and a grouped listbox               |
| `model.ts`           | Pure: `parseQuery` (scopes), `palettePages` (the sidebar's pages), `hitGroup`, `matches` |
| `messages.ts`        | The `palette.*` strings                                                                  |

## What it lists

- **Pages and forms in your sidebar**: `palettePages(useNavigation(person).model)`, every
  entry of every sidebar group (folded ones too) and New ▾'s forms, each once, in sidebar
  order. The same set as the sidebar, never more (U5); `palette.test.tsx` proves it for
  every person of backlog section 2.
- **Firewall rules, work items, people, entities**: only what `GET /search` returned (the
  API filters by policy and masks CID titles). The palette shows each hit's title, id and
  subtitle as returned, with the kind word read from the id; no other call per hit. A title
  the hit's `maskedFields` names is the placeholder (`isMasked`, AN-083); a real title that
  reads like the marker is text.
- **Recently opened**: before anything is typed, the ids opened in this tab
  (`useRecentlyOpened`, `src/home/recent.ts`): ids only, in memory, no fetch.

Scopes: `#` firewall rules, `@` people (search hits only), `>` pages and forms (no search
call). Search starts at two characters after the prefix, 200 ms after typing stops.

## Keys

| Keys          | Does                                                                                    |
| ------------- | --------------------------------------------------------------------------------------- |
| Ctrl K, ⌘K, / | Opens the palette (`/` outside fields; Ctrl K again while open: selects the typed text) |
| ↑ ↓           | Moves through every option, wrapping; Ctrl Home / Ctrl End: first, last                 |
| Enter         | Opens the page, work item, entity or rule                                               |
| Shift Enter   | A work item in the side peek (`useOpenPeek`), an entity in the drawer; a page as Enter  |
| Escape        | Closes; focus returns to where the palette was opened                                   |
| Tab           | Stays inside the dialog (the field and "Close (Esc)")                                   |

The palette closes before it navigates. It never approves, runs or changes anything: it only
reads (`GET /me`, `GET /queues`, the counts the sidebar already has, `GET /search`).

## Accessibility

A modal `dialog` named "Search or jump to" holding one Workstation window
(`<WindowGroup><Window id="palette" controls={[]} initiallyActive>`). Inside: a `search`
landmark and a `combobox` (both "Search work items, devices, users and more", the names
of the former top bar search), `aria-activedescendant` on the active `option`, options in
named `group`s of a `listbox` "Search results", and a `status` live region with the count,
"Searching…", the empty and the error message.
