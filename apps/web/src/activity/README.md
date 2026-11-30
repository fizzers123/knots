# Activity feed and markdown composer (VS-034)

GitLab-style feed for every ticket type: system notes as compact lines, comments as
cards with avatar, handle and time, a filter (all, comments, history) and a markdown
composer. It talks to the VS-014 endpoints (`listActivity`, `createComment`,
`previewMarkdown`); every response is validated with the generated zod schemas through
`callApi`.

## Using it on the ticket page

`ticketSlots.tsx` mounts the feed on every ticket page (slot `main.afterContext`, VS-032).
The feed is the "Activity" window of the kit (`src/ui` `Window`, id `ticket.activity`,
RD-021): the filter sits in the window's toolbar, the note says "c to comment" when the
composer is there, and the window's content carries `data-activity-feed`, which the ticket
page's `c` key uses to focus the comment box. It can be collapsed and opened over the page,
never hidden. The feed opens
with the composer only for `analyst_l1`, `analyst_l2`, `incident_responder` and `approver`
(from `GET /me`; unknown means read only). The composer's link placeholder is built from
parts, so the production bundle holds no absolute URL literal (`src/shell/dist.test.ts`).
Elsewhere:

```tsx
import { ActivityFeed } from "../activity";

<ActivityFeed ticketId={ticket.id} />                        // h2 "Activity", with composer
<ActivityFeed ticketId={ticket.id} canComment={false} />     // read only (auditor)
<ActivityFeed ticketId={ticket.id} headingLevel={3} />       // inside an h2 section
```

The component has no type-specific logic; the tests run it on incidents, hunts,
firewall requests, recertifications, joiners and service requests. After a comment is
saved it invalidates `activityQueryKey(ticketId)`, so a host that writes activity itself
(actions, transitions) can invalidate the same key to refresh the feed.

Also exported from `index.ts`:

| Export                                                            | Use                                                                                                                                                                |
| ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `MarkdownComposer`                                                | Write and Preview tabs, toolbar, Ctrl+Enter. `onSubmit(textMd)` resolves to clear, rejects to keep the text; `ticketId` scopes reference resolution in the preview |
| `MarkdownHtml`                                                    | Renders server HTML (`ActivityEntry.html`, a ticket's rendered description) after the DOMPurify pass; plain `fallbackText` when `html` is empty                    |
| `sanitizeHtml`, `APP_PATH_RE`                                     | The client sanitizer and the in-app link pattern                                                                                                                   |
| `activityQueryOptions`, `previewQueryOptions`, `activityQueryKey` | TanStack Query options                                                                                                                                             |

## Rendering and sanitizing (NFR-11)

- An entry whose `maskedFields` names `textMd` (AN-083) shows the placeholder "Client data
  masked", never its text or `html`; a real text that reads like the marker is rendered as
  any text (`masked.test.tsx`).
- An entry whose `maskedFields` names `createdAt` shows the placeholder for when it was
  written; one that names `editedAt` keeps the "edited" marker without its time (AN-105,
  `maskedTimes.test.tsx`).

- The web app never renders markdown itself. Comments and notes show the server's `html`;
  the preview shows `POST /markdown/preview`, which is byte for byte what the server
  stores for the same text and reader. Both go through the same `MarkdownHtml`, so the
  preview equals the stored result (tested).
- `sanitize.ts` repeats the nh3 allowlist of `packages/markdown` with a private DOMPurify
  instance: the same tags, no `svg`/`math`/forms, `img` only for the ticket's own
  attachments (below), attributes per tag, the same class
  allowlist, no `style` (the CSP forbids inline styles), no `id`/`name`/`data-*`/`aria-*`
  from the server. Links keep `href` only for `https://` (no credentials, no whitespace)
  or an exact server reference path; every link gets `rel="noopener noreferrer nofollow"`.
  Task list checkboxes are forced to disabled checkboxes with a translated name.
- Reference links become in-app paths and route without a page load (plain clicks; Ctrl
  or middle click keep the browser behaviour):

  | Server href              | In-app path                                                      |
  | ------------------------ | ---------------------------------------------------------------- |
  | `/tickets/SEC-INC-48213` | `/tickets/SEC-INC-48213` (VS-032)                                |
  | `/users/rkeller`         | `/entities/user:rkeller` (VS-033)                                |
  | `/rules/88`              | `/rules/88`, kept: no route is registered for it yet (see below) |

- An entry without `html` (zod default `""`) shows `textMd` as text, never as HTML.

## Screenshots and files in comments (ADR 0023, AT-005)

The composer and the portal's reply box take files three ways: **Ctrl+V / ⌘V** in the
field (a screenshot from the clipboard, or files copied in the file manager), **drag and
drop** onto the composer, and the **Attach files** control (a native file input drawn as
a button, so the keyboard, screen readers and Playwright's `setInputFiles` all reach it).

- **Checks before sending** (`attachments.ts`, the rules of `vibesoar_contracts.activity`
  and `vibesoar_attachments.sniff`): at most 5 files, 10 MB each, 20 MB together; a file
  name of 1 to 120 characters without `/`, `\`, `..`, control or formatting characters
  (the generated zod pattern cannot check C0 controls, so this does); and the type by the
  bytes, the extension and the browser's type together: PNG, JPEG, GIF, WebP, PDF (ending
  in `%%EOF`), OOXML by name, and UTF-8 text as `.txt`, `.log`, `.csv`, `.json`, `.eml`
  without markup or a script header. Executables, archives, legacy Office, SVG and HTML are
  refused with the text of A3. The server still decides; these checks only explain early.
- **Screenshots** are named `screenshot-YYYY-MM-DD-HHMM.png` (local time); a second one in
  the same minute gets `-2`. Every accepted image whose name can stand in a link is placed
  at the cursor on its own line as `![Screenshot 14:32](attachment:<name>)`; removing the
  chip removes its references. A reference to a file that is not attached stops the send
  (`attachment_reference_unknown` before the server says it).
- **Chips**: thumbnail (a `blob:` URL, revoked on remove, on send and on unmount; the file
  icon when the page's CSP refuses `blob:` images), name, size and "Remove {name}".
- **Sending**: the files are base64-encoded one by one ("Preparing file 1 of 2…"), then sent
  with the comment in one `createComment` (`commentBody()` checks the body with
  `schemas.CreateCommentBody` first; without files the body is exactly as before). The
  server's refusals `attachment_*` and 413 have catalog texts (`attachmentErrorKey`).
- **Live region**: "2 files attached.", each refusal, "Removed {name}." and "Comment added
  with 2 files." (the composer's one status region; the portal box has its own).
- **In the feed** (`CommentAttachments`): images the text does not already show as
  thumbnails that open full size in a new tab; documents as chips with size, the first 12
  hex digits of the SHA-256 with a copy button (the full hash, or shown to select when the
  clipboard refuses), and the state "Scanning…", "Download" (only when `clean`), "Blocked:
  flagged by the virus scanner" with the signature, or "Scan failed: held for a platform
  admin". The portal's requester view shows the same for a reply's files.
- **Inline images** (A8): `sanitizeHtml(html, { ticketId })` keeps `<img>` with `src` and
  `alt` only, and only when `src` is exactly `/api/v1/tickets/<ticketId>/attachments/<uuid>`;
  it wraps it in a link to the same URL (new tab, `rel`), and gives an image without alt
  text its file name. Without `ticketId` (system notes, descriptions, notebooks) every image
  is dropped as before. `MarkdownHtml` takes `ticketId` and `attachments` for this.

```tsx
const attachments = useAttachments({ insertText, onRemoved });   // paste, drop, pick, encode
<textarea onPaste={attachments.onPaste} … />
<form {...attachments.dropHandlers}> … <ComposerAttachments state={attachments} /> </form>
await createComment(id, commentBody(text, await attachments.encode(), "requester"));
<CommentAttachments ticketId={entry.ticketId} attachments={entry.attachments} html={entry.html} />
```

`vite dev` (`devHandlers.ts`) keeps comments with files in memory, serves them back like
`getAttachment`, "scans" a document after 3 s (the EICAR test string is blocked with its
system note) and seeds SEC-INC-48213 with a drawn console screenshot, a clean PDF, a
blocked sample and a log that stays "Scanning…".

## XSS suite

`xss.test.tsx` with the payloads in `test/payloads.ts`: script tags, `javascript:`,
`data:`, `vbscript:` and obfuscated schemes, image `onerror`, SVG and MathML, attribute
injection, DOM clobbering, iframes, styles, meta refresh, mutation-XSS shapes. Each one is
fed as hostile server HTML through `sanitizeHtml`, through the feed (comments and notes)
and through the preview; the markdown payloads of VS-014 are also fed as text. The Vitest
jsdom environment runs inline handlers (`runScripts: "dangerously"`), so the payloads
write a mark on `<html>` when executed; the tests fire click, mouseover, focus, error,
load, toggle and animation events on every rendered element and fail on the mark or on
any structural problem (`test/inert.ts`). A positive control proves the mark works.

The attachment cases of AT-003 are there too: an `<img onerror>`, `javascript:` and
obfuscated schemes, another ticket's attachment, protocol-relative and absolute URLs,
`data:` and `blob:`, path traversal, query and fragment suffixes, a non-UUID id, SVG
`<image>` and `<picture>`: all dropped; an allowed image keeps `src` and `alt` only.
`inertProblems(root, { ticketId })` accepts exactly that image and its link.

Playwright is not set up yet: **VS-042 runs the same payloads in a real browser** against
the built app (`test/payloads.ts` is plain data so the e2e suite can import it).

## Keyboard and layout

- Filter: a native radio group (arrow keys), with a visible focus ring on the styled label.
- Composer tabs: WAI-ARIA tabs (Left/Right, Home/End, automatic activation). Toolbar:
  WAI-ARIA toolbar with one tab stop and roving focus. Ctrl+B and Ctrl+I in the field,
  Ctrl+Enter (Cmd+Enter) anywhere in the composer sends. Success is announced in a
  status region, errors in an alert linked to the field with `aria-describedby`.
- 1280px and 400px: headers, filter, toolbars and footers wrap, long words and code
  scroll inside the card, the avatar hides below 30rem (`layout.test.ts` checks the CSS
  statically; VS-042 checks both widths in a browser).

## Strings

All text is in `messages.ts` (`activity.*`). Dates use `Intl.DateTimeFormat` with the
current locale.

## Needed outside this folder

- The CSP (`apps/web/index.html`, `vite.config.ts` `relaxCspForDev`, `infra/docker/nginx.conf`,
  `src/shell/dist.test.ts`) has `img-src 'self' blob:` (AT-005 contract change), so the
  composer's `blob:` thumbnails show. Under a CSP without `blob:` the chip falls back to the
  file icon.

- `/rules/<n>` (rule `#88`) is resolved by the shell (`RulePage`) to the rule's entity page.
- The contract describes query parameters as never null, so `api.ts` leaves the cursor out
  on the first page.
