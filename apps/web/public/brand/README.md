# KNOTS brand assets

The KNOTS mark is a knot of two loops with five nodes. It stands for one platform that ties together every security process. The name is always written in capitals: **KNOTS**. Tagline: "One platform. Every security process. Connected." Decision D1 of `docs/history/knots/KNOTS_BACKLOG.md`, rebrand rules in `docs/adr/0010-knots-rebrand-of-the-product-surface.md`.

All files are hand-drawn SVG. They use no fonts, images, scripts or external references (NFR-01), so they work offline and under the strict CSP.

## Files

| File             | Content                                                        | Colour                                                 | Use                                               |
| ---------------- | -------------------------------------------------------------- | ------------------------------------------------------ | ------------------------------------------------- |
| `knots-mark.svg` | The knot only, `viewBox="0 0 64 28"`, no text                  | `currentColor` (stroke and nodes)                      | App header, sidebar, small places, loading states |
| `knots-logo.svg` | The mark plus the word KNOTS, `viewBox="0 0 176 28"`           | `currentColor`                                         | Login page, about page, documents                 |
| `favicon.svg`    | The mark on a rounded dark green square, `viewBox="0 0 32 32"` | Fixed: teal stroke, light nodes, dark green background | Browser tab icon, bookmarks, installed app icon   |

The word KNOTS in `knots-logo.svg` is drawn as paths, not as text, so it looks the same on every system and needs no font.

## Colours

| Token         | Hex       | Use                                                  | Contrast                          |
| ------------- | --------- | ---------------------------------------------------- | --------------------------------- |
| Knot teal     | `#5fd3b0` | The mark on dark backgrounds                         | 8.1:1 on Deep green               |
| Deep green    | `#152b28` | Brand panel, favicon background, dark theme surface  | 14.9:1 against white              |
| Node white    | `#f2fffb` | Nodes in the two-tone version (favicon, login panel) | 14.5:1 on Deep green              |
| Teal on light | `#0f6b57` | The mark and teal accents in the light theme         | 6.4:1 on white (WCAG AA for text) |

Do not use Knot teal on white: the contrast is 1.8:1. Use Teal on light instead. The design tokens of the web app (KN-010) take these values; this table is the reference.

## Usage

- **Theming.** `currentColor` only resolves to the surrounding text colour when the SVG is inlined in the page (for example imported as a React component or copied into the markup). In an `<img>` tag `currentColor` falls back to black. When an `<img>` is needed, use the file as a CSS `mask-image` and set `background-color` to the theme colour.
- **Two-tone mark.** The nodes are grouped under the class `knots-node`, and the letters under `knots-word`. A stylesheet can colour them on their own, for example `.knots-node { fill: #f2fffb; }` on Deep green, as in the reference artwork. Never use `style` attributes: the CSP forbids inline styles.
- **Accessible name.** The mark and the logo carry `role="img"` and `aria-label="KNOTS"`. When the word KNOTS already stands next to the mark, hide the mark from screen readers with `aria-hidden="true"`.
- **Sizes.** The favicon is drawn for 16 px and stays legible up to 512 px. Use the mark at 16 px height or more, and the logo at 20 px height or more. Below that, use the favicon.

## Clear space

Keep free space on every side of the mark and the logo equal to **half the mark's height** (14 units in the `viewBox`, so 8 px around a 16 px mark). No text, border or other logo goes into that space.

## Do not

- Stretch, rotate, outline or add shadows or gradients to the mark.
- Rearrange, add or remove nodes. There are always five: the crossing and the outer top and bottom of each loop.
- Set the word KNOTS in another typeface next to the mark. Use `knots-logo.svg`.
- Load the files from anywhere other than the app's own origin.
