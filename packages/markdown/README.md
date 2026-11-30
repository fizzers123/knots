# vibesoar-markdown

Markdown render and sanitize for comments, descriptions and notes (NFR-11). The API stores
raw markdown and renders it with `render()`; `POST /api/v1/markdown/preview` returns the same
string, byte for byte. The web app sanitizes that HTML again with DOMPurify (VS-034).

```python
from vibesoar_markdown import Reference, extract_references, render

refs = extract_references("Rule #88 is wider than FW-REQ-31402. @rkeller please check.")
html = render(text_md, visible=lambda ref: ref in allowed)  # allowed: refs the reader may see
```

## Two layers

| Layer | What it does |
|---|---|
| markdown-it-py | CommonMark, tables, strikethrough, task lists (`mdit-py-plugins`, disabled checkboxes), code blocks. Raw HTML off. Images only for a comment's own files (below); every other image renders as before (an `https` one as `!` and a link, anything else as text), so a text never makes the browser fetch a URL of its choosing (NFR-01, NFR-02). Links only `https://`; anything else stays text. |
| nh3 | Tag and attribute allowlist, `https` as the only scheme, relative links only for `/tickets/<id>`, `/rules/<n>`, `/users/<login>`, classes limited to reference, task list and `language-*` classes, `style` limited to `text-align`, every link gets `rel="noopener noreferrer nofollow"`. `<img>` only with `sanitize(html, attachments_of=<ticket>)`: `src` and `alt` only, `src` exactly `/api/v1/tickets/<that ticket>/attachments/<uuid>`; no link ever points to an attachment URL. |

## Attachments (ADR 0023 A8)

```python
from vibesoar_markdown import AttachmentLinks, attachment_href, attachment_references, render

files = AttachmentLinks("SEC-INC-48213", {"screenshot-2026-11-06-1432.png": attachment_id})
html = render(text_md, visible, attachments=files)
# ![Screenshot 14:32](attachment:screenshot-2026-11-06-1432.png) becomes
# <img src="/api/v1/tickets/SEC-INC-48213/attachments/<id>" alt="Screenshot 14:32">
unknown = set(attachment_references(text_md)) - {attachment_href(n) for n in names}
```

- `attachment:<name>` (lower case) in an image resolves only to a file in `attachments`;
  an unknown name, a raw attachment URL, another ticket's URL, `//host` or any scheme stays
  text. A link to `attachment:<name>` keeps its text only.
- The alt text is plain text: no formatting, no reference links.
- `attachment_references(text)` lists every `attachment:<name>` destination of an image
  or a link (normalized as markdown-it does, compare with `attachment_href(name)`); the API
  refuses unknown ones. Code is skipped.
- `checks.inert_problems(html, attachments_of=<ticket>)` accepts exactly those images.

## References

| Written | Kind | Link (when visible) |
|---|---|---|
| `SEC-INC-48213` | ticket (format of `vibesoar_contracts.ids`) | `/tickets/SEC-INC-48213` |
| `#88` | firewall rule | `/rules/88` |
| `@rkeller` | mention | `/users/rkeller` |

References inside code and inside links are ignored. `render()` links nothing unless the
`visible` callback says so (deny by default); the API decides with the reader's permissions.

## Tests

`tests/test_xss.py` is the XSS suite: script tags, `javascript:` and other schemes, image
`onerror`, SVG and more, through `render()` and through the sanitizer alone, also with a
comment's files and an image ticket. `tests/test_attachments.py` covers the attachment
images: `<img onerror>`, `javascript:`, another ticket's attachment URL and
protocol-relative URLs all stay text.
`vibesoar_markdown.checks.inert_problems(html)` lists anything that could run code and is
reused by the API tests.
