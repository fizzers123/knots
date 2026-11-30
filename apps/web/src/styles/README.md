# Styles: Workstation tokens, fonts and bevels

The global styles of the web app (ADR 0020 U1, `docs/history/redesign/REDESIGN_BACKLOG.md` sections 3.1 and
3.2). Only this folder adds global CSS. Features use CSS modules with `var(--…)` tokens
and the classes named in `classes.ts`.

- `tokens.css`: every token, light by default; dark via `data-theme="dark"` on `<html>`
  or the OS preference when the theme is "System" (`src/shell/theme.ts`). The explicit
  dark block and the system dark block must stay identical (tested).
- `base.css`: the bundled fonts, reset, typography, focus ring, and the bevel and title
  bar helpers.
- `classes.ts`: the global class names, for use as `className={bevelRaised}`.
- `tokens.test.ts`: WCAG AA contrast of every pairing in both themes, the section 3.1
  palette, the section 3.2 metrics, the fonts, and rules for CSS modules.

## Tokens

The names that existed before keep working and now carry Workstation values, so pages
that only use tokens restyle without code changes:

| Existing name | Now |
|---|---|
| `--color-bg` | the chassis (page) |
| `--color-surface` | the content well |
| `--color-surface-sunken`, `--color-surface-hover` | sunken field, hover row |
| `--color-border`, `--color-border-strong` | rule lines, 3:1 lines |
| `--color-accent` | the KNOTS green |
| `--radius-sm`, `--radius-md`, `--radius-lg` | `0`: bevels, not rounding (`--radius-full` stays for pills and avatars) |
| `--font-sans` | Atkinson Hyperlegible Next, then Inter for Greek and Cyrillic |
| `--font-mono` | Chivo Mono |
| `--line-height-normal` | 1.45 |
| `--layout-sidebar-width` | 248 px |

New tokens:

| Group | Tokens |
|---|---|
| Surfaces | `--color-chassis`, `--color-face` (window frame, buttons), `--color-well` (window content), `--color-raised` (panels, tiles, fields) |
| Title bars | `--color-titlebar-active`, `--color-on-titlebar-active`, `--color-titlebar-inactive`, `--color-on-titlebar-inactive`, `--color-focus-on-titlebar-active` (focus ring of a control on the green bar) |
| Bevels | `--color-bevel-light`, `--color-bevel-light-inner`, `--color-bevel-dark`, `--color-bevel-darker`, `--bevel-width` |
| Severity | `--color-severity-critical`, `-high`, `-medium`, `-low` |
| Layers | `--color-layer-bronze`, `-silver`, `-gold` |
| Classification | `--color-classification-internal`, `-confidential`, `-cid` |
| Type | `--font-display` (Chivo, titles), `--font-body`, `--font-size-base` (14 px), `--font-size-titlebar`, `--font-weight-heavy` (800) |
| Windows | `--window-padding` (3 px), `--window-titlebar-height` (22 px), `--window-control-width` × `--window-control-height` (18 × 16 px), `--window-control-gap` (6 px, centres 24 px apart), `--table-row-height` (32 px) |
| Motion | `--duration-press` (80 ms; the global reduced-motion rule turns it off) |

Every status, layer and classification colour has 4.5:1 on the well and on the face in
both themes, so it may colour text there. Status never depends on colour alone (U1): a
severity is a dot plus the word, a layer a square plus its name, a classification a
named pill.

Two values differ from the table in section 3.1, each to meet a contrast rule the
table's value missed. Both are asserted in `tokens.test.ts`:

- the light chassis is `#d5d9df` (table `#d3d7dd`), so the KNOTS green has 4.5:1 on
  the page (4.46:1 before);
- the dark `--color-bevel-light` is `#878f9a` (table `#4a515b`, now
  `--color-bevel-light-inner`). No colour darker than the dark face reaches 3:1
  against it, so in dark mode the light edge carries the window boundary (3.2:1). In
  light mode the darker edge carries it (4.8:1).

## Classes

| `classes.ts` | Class | Use |
|---|---|---|
| `bevelRaised` | `bevel-raised` | window frame, panel, tile |
| `bevelSunken` | `bevel-sunken` | input, search field |
| `bevelWell` | `bevel-well` | the content well inside a window |
| `bevelPressed` | `bevel-pressed` | a raised control shown pressed |
| `bevelButton` | `bevel-button` | a raised button on the face colour; presses in on `:active` and while `aria-pressed="true"` |
| `windowFace` | `window-face` | face colour and the 3 px frame padding; combine with `bevelRaised` |
| `titlebar` | `titlebar` | the 22 px title bar, grey |
| `titlebarActive` | `titlebar-active` | add to `titlebar` on the active window: solid KNOTS green |
| `mono` | `mono` | ids, IPs, clocks: Chivo Mono with tabular figures |
| `visuallyHidden` | `visually-hidden` | hidden visually, read by screen readers |

The bevel classes set borders and inner lines only; pick the background with a token.
A window, for example:

```tsx
import { bevelRaised, bevelWell, titlebar, titlebarActive, windowFace } from "../styles/classes";

<section className={`${windowFace} ${bevelRaised}`} aria-labelledby="w-summary">
  <div className={active ? `${titlebar} ${titlebarActive}` : titlebar}>
    <h2 id="w-summary">Summary</h2>
  </div>
  <div className={`${bevelWell} ${styles.body}`}>…</div>
</section>;
```

with `.body { background: var(--color-well); margin-top: var(--window-padding); }` in
the feature's CSS module.

## Fonts (NFR-01, NFR-10)

`base.css` imports `@fontsource-variable/atkinson-hyperlegible-next`, `chivo`,
`chivo-mono` and `inter` (exact versions in `package.json`). Vite emits their woff2
files into `dist/assets/`, served from the app's own origin; the CSP keeps
`font-src 'self'`. The fonts are under the SIL Open Font License 1.1, allowed in
`licenses-allowlist.toml` with its reason. Inter stays as the fallback for scripts the
Workstation fonts do not cover.
