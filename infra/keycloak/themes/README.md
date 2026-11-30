# KNOTS Keycloak login theme

`knots/` is the login theme of the realm `vibesoar` (`"loginTheme": "knots"` in `../import/vibesoar-realm.json`). Compose mounts it read-only into the Keycloak container (`infra/docker-compose.yml`, `./keycloak/themes/knots:/opt/keycloak/themes/knots:ro`). Keycloak 26 `start-dev` does not cache themes, so a change shows on the next page load; recreate the container only when you add the mount.

## What a person sees (RD-013)

Every Keycloak login page (sign-in, the one-time code, the step-up re-authentication, errors and the other flow pages) shows one Workstation window, as in `docs/design/workstation/` and ADR 0020 U1 and U6:

- a platinum chassis; in dark mode the dark chassis (`prefers-color-scheme`);
- a bevelled window with the solid KNOTS green title bar, the knot and "KNOTS" (the title bar is always active: there is only one window);
- the page title, the language menu and the form in a sunken well; raised buttons, the primary one in green; square corners everywhere;
- the tagline under the window.

The step-up is the same sign-in page: the API sends `prompt=login&max_age=0`, Keycloak shows the user name read-only with "Restart login", the note "Please re-authenticate to continue", the password and then the one-time code.

## Files

| File                                    | Content                                                                                                                                                                                         |
| --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `login/theme.properties`                | Extends `keycloak.v2` (PatternFly 5, served by Keycloak itself); the stylesheets in order: the parent's `css/styles.css`, `css/fonts.css`, `css/knots.css`; the favicon                         |
| `login/template.ftl`                    | The layout of every page: the window, the title bar, the well. Same macro, sections and element ids as `keycloak.v2`'s, so its page templates work unchanged                                    |
| `login/login.ftl`, `login/login-otp.ftl` | `keycloak.v2`'s sign-in and one-time code pages without inline event handlers                                                                                                                  |
| `login/resources/css/fonts.css`         | `@font-face` for Chivo, Atkinson Hyperlegible Next and Chivo Mono, Latin and Latin Extended                                                                                                    |
| `login/resources/fonts/<family>/`       | The woff2 files, unmodified from the web app's `@fontsource-variable` packages (5.3.0, as `apps/web/package.json`), and `OFL.txt`, the SIL Open Font License 1.1 they are published under    |
| `login/resources/css/knots.css`         | The Workstation look. The colour values are copied from `apps/web/src/styles/tokens.css` (light and dark); the check below compares them                                                        |
| `login/resources/js/knots-head.js`      | PatternFly's dark class from `prefers-color-scheme`, before the first paint                                                                                                                     |
| `login/resources/js/knots-login.js`     | What `keycloak.v2` did in inline scripts: session polling, the once-only links, the button disabled after submit, the language menu, picking one of several OTP devices                         |
| `login/messages/messages_*.properties`  | `knotsName` (KNOTS) and `knotsTagline`, in English in every language (ADR 0010). All other texts are Keycloak's own translations                                                                |
| `login/resources/img/`                  | The favicon and the KNOTS logo                                                                                                                                                                  |

## Rules the theme keeps

- **No external resource (NFR-01).** Every stylesheet, script, font and image comes from Keycloak's own origin (`${url.resourcesPath}` or `${url.resourcesCommonPath}`). No CDN, no web font service, no `@import`.
- **Strict CSP.** No inline `<script>`, no `on…=` handler, no `javascript:` URL, no `style` attribute. `keycloak.v2`'s inline scripts live in the two files under `resources/js/` and read their values from `data-` attributes. Pages that keep the parent's template (for example WebAuthn, which the realm does not use) may still carry the parent's inline scripts.
- **The fields stay.** Field names, ids and labels are Keycloak's: "Username", "Password", "One-time code", the button "Sign In" (`e2e/src/auth.ts`, `e2e/operators/session.ts`). Keep them when you change a template.
- **Same colours as the app.** Change `knots.css` together with `apps/web/src/styles/tokens.css`.

## The check

`tests/test_knots_theme.py` (pytest, standard library only):

```sh
uv run pytest infra/keycloak/themes/tests
```

It fails when a theme file names another origin (any `scheme://` or `//host` outside comments, the SVG namespace aside), a stylesheet uses `@import`, a `data:` or absolute URL, or a `url()` that is not a file of the theme; when a template loads `src` or `href` from anything but a Keycloak URL; when a script imports anything but a theme file or sends a request; on an inline script, handler, `javascript:` URL or `style` attribute; when a font is missing, is not woff2, is not declared, or has no OFL text next to it; when the sign-in or OTP template loses a field the e2e suite uses; and when a colour differs from the web app's tokens in light or dark.

The pages themselves are rendered by Keycloak. On an isolated stack (`e2e/stack/README.md`), `e2e/tests/10-roles.spec.ts` and `e2e/tests/11-sign-out.spec.ts` sign in and step up through them, and the browser's request log shows that every request stays on Keycloak's origin.
