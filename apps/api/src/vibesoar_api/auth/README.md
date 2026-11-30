# Authentication (`vibesoar_api.auth`, VS-010)

OIDC login against Keycloak with enforced MFA, server-side sessions and step-up (NFR-03).
The realm and demo users are described in `infra/keycloak/README.md`.

## Flow

1. `GET /api/v1/auth/login?returnTo=/path` redirects to the IdP: authorization code flow with
   PKCE S256, random `state` and `nonce`. A short-lived `__Host-vibesoar_login` cookie
   (HTTP-only, Secure, SameSite=Lax) binds the flow to the browser (login CSRF). It holds
   one fresh random binding token per flow the browser has out, newest last, at most 5
   (FT-094): a second tab, or two pages that found the session over, each start a flow,
   and the one the person completes still finds its binding. Malformed values are dropped;
   a value planted before the login never binds the new flow.
2. `GET /api/v1/auth/callback` checks state (single use, 10 min), the browser binding (one of
   the cookie's tokens is the flow's) and the
   RFC 9207 `iss` parameter, exchanges the code, verifies the ID token (JWKS signature with
   RS256/PS256/ES256 only, `iss`, `aud`, `azp`, `exp`, `iat`, `nonce`) and **requires MFA**:
   an `amr` value in `VIBESOAR_AUTH_MFA_AMR_VALUES` (default `otp`, `mfa`, `hwk`, `swk`) or an
   `acr` in `VIBESOAR_AUTH_MFA_ACR_VALUES` (default `mfa`). Without it the answer is
   `401 mfa_required` with a message telling the user to sign in with their one-time code.
   A callback refused at the first check (unknown or used `state`, not this browser's,
   older than `VIBESOAR_AUTH_LOGIN_TIMEOUT_SECONDS`) answers a browser (`Accept: text/html`)
   with a `303` to `<web>/signed-out?result=login-expired` (with the flow's `returnTo` when
   the flow was this browser's), the page with one "Sign in again" and nothing automatic;
   anything else still gets `400 bad_request`. Nothing is signed in either way, and the
   log says why (`auth.callback_refused`, `reason` `unknown_state`, `unbound` or `expired`,
   no token). A successful sign-in clears the login cookie, so the flows of other tabs end
   on that page too, and their "Sign in again" passes through the IdP's open SSO session.
3. A new session gets a fresh random token in `__Host-vibesoar_session` (HTTP-only, Secure,
   SameSite=Strict, Path=/). The browser lands on `VIBESOAR_AUTH_WEB_BASE_URL` + `returnTo`
   (same-origin paths only).
4. `POST /api/v1/auth/logout` (GP-003) deletes the session and clears the cookie, then ends
   the IdP's SSO session **on the back channel**: a form POST of `client_id` and the
   session's refresh token to the discovery's `end_session_endpoint` (Keycloak answers
   `204`). The browser goes straight to the web app's signed-out page,
   `VIBESOAR_AUTH_WEB_BASE_URL/signed-out?result=ended|sso-open`: no IdP page in between
   ("Do you want to log out?"), no `id_token_hint`, no token in any URL. See "Sign-out" below.

The browser endpoints are not in the OpenAPI contract; `GET /api/v1/me` (`getMe`) is. For an `employee` it also lists `directReports` (`vibesoar_api.directory`): the active people whose line manager the caller is, empty when the database cannot be read.

## Sign-out (GP-003)

| Step | What happens |
|---|---|
| 1 | A running eligibility refresh of the session (it rotates the refresh token) is awaited, bounded by `AUTH_IDP_LOGOUT_TIMEOUT_SECONDS`, so the latest token names the session |
| 2 | The KNOTS session is deleted **before** the IdP is asked: the cookie is dead whatever the IdP does (fail safe, NFR-12) |
| 3 | Back-channel logout at the IdP (`OidcClient.end_idp_session`, through `OIDC_INTERNAL_URL` when set), cut off after `AUTH_IDP_LOGOUT_TIMEOUT_SECONDS` (default 3) |
| 4 | Open role activations close (`session_ended`), then **one** `auth.logout` record with `idpLogout` and `idpSessionEnded` |
| 5 | `303` to the signed-out page; with `Accept: application/json`, `{"redirectTo": ...}` |

`idpLogout` is `ended` (2xx: the SSO session is over, the next sign-in asks for the
password), `refused` (4xx), `unavailable` (unreachable, timed out, 5xx, no endpoint) or
`unlinked` (the session holds no refresh token). Only `ended` gives `?result=ended`;
everything else, and a logout without a session, gives `?result=sso-open`, and the page
says the single sign-on session may still be open. A failure logs
`auth.idp_logout_failed` with the session id and the outcome code only. CSRF and rate
limits come from `vibesoar_api.security` (cross-origin write guard, the `/api/v1/auth/*`
limits); `test_logout.py` checks both on this route.

The Keycloak client needs nothing extra: a public client may log out its own sessions
with `client_id` and a refresh token, a confidential one sends its credentials as on the
token endpoint. `OIDC_POST_LOGOUT_REDIRECT_URI` is no longer used by sign-out (nothing
goes through the browser), only still validated.

## Sessions

- Server side only. The store key is the SHA-256 of the cookie token. ID and access tokens
  are verified and dropped. The refresh token is kept in the in-memory session only, to
  re-read eligibility (below); it is never logged, written to the database or returned.
- Idle timeout 15 min, absolute 8 h (`VIBESOAR_AUTH_SESSION_IDLE_SECONDS`,
  `VIBESOAR_AUTH_SESSION_ABSOLUTE_SECONDS`). Expired or unknown cookies are cleared, except
  a cookie that a step-up rotated in the last two minutes: a late request with it gets its
  `401` without `Max-Age=0`, so it never logs the browser out of its new session.
- `InMemorySessionStore` fits the single-process demo. A shared store implements the
  `SessionStore` protocol (`get`, `put`, `touch`, `delete`) for a scaled API.

## Middleware and principal

`setup(app)` (found by discovery) installs a middleware that turns the session cookie into a
`vibesoar_api.kernel.principal.Principal` on `request.state.principal`. Keycloak realm roles
map to `vibesoar_contracts.enums.Role`; unknown roles are dropped (deny by default). Groups
map to `groupIds`, the `clearance` claim to `maxClassification` (default `internal`).

## Eligible and active roles (LV-040)

The realm roles are what a person is **eligible** for, not what they work in.
`Principal.roles` is, on every request, the **active** roles that are still eligible
(`vibesoar_policy.roles.effective_roles`), so every authorization path that reads
`principal.roles` sees only what the person switched into.

- **Sign-in** opens the default role (`knots_default_role` user attribute when it names an
  eligible role, else the least privileged eligible role) as a `role_activations` row,
  time boxed by its role and by the session; `employee` is always active when eligible.
  AN-045: the default is never a role that needs step-up (`vibesoar_policy.roles`
  `may_be_default`: not in the active version's `stepUp`, the step-up floor or the case
  roles), the attribute included. A person whose eligible roles all need step-up (the
  DPOs, `sbrunner`, `msteiner`, `auditor1`, the admins) starts with no role active, no
  row and no record, and `GET /me` answers `defaultRole: null`; they activate a role with
  the step-up like any other.
  If the person holds a conflicting role in another live session, the new session starts
  without its default, and that is one `role.activation_refused` record (reason
  `default_conflict`, outcome `denied`).
- **Activations** (`activations.py`): `DbRoleActivationStore` writes `role_activations`
  (migration 0016) and its outbox event in one transaction, under a per-person advisory
  lock, so parallel requests cannot pass the conflict check together. Each request reads
  the session's open rows; expiry is enforced by time, whatever the row says. Expired rows
  close as `role.expired` at the next request of the session or the next sweep (every
  role route sweeps). If the rows cannot be read, the principal keeps `employee` only.
  Signing out, a session timeout or the IdP ending the session closes them
  (`session_ended`). `InMemoryRoleActivationStore` has the same rules for tests.
- **Eligibility follows the IdP** (`lifecycle.py`). When the eligibility is older than
  `VIBESOAR_AUTH_ELIGIBILITY_REFRESH_SECONDS` (default 60, `0` = every request) the next
  request runs a refresh grant on the back channel and checks the new ID token (issuer,
  subject, audience, signature). **Single flight per session**: requests that arrive while
  it runs keep the last verified eligibility at once instead of queueing; sessions never
  wait for each other. The whole refresh is cut off after
  `VIBESOAR_AUTH_ELIGIBILITY_REFRESH_TIMEOUT_SECONDS` (default 2); after an unreachable
  IdP the next attempt waits `VIBESOAR_AUTH_ELIGIBILITY_RETRY_SECONDS` (default 30). A
  black-holed IdP so costs at most one slow request per session per back-off window. A removed role drops on that
  request and its activations close as `ineligible`; the change is `auth.eligibility_changed`
  with the roles added and removed. If the IdP refuses the refresh the session ends
  (`idp_session_ended`); if it cannot be reached, the last verified eligibility holds for
  `VIBESOAR_AUTH_ELIGIBILITY_MAX_STALE_SECONDS` (default 900), then the session ends
  (`eligibility_unverified`); the same holds for a session the IdP gave no refresh token.
  A step-up refreshes eligibility too.
- **Audit.** The middleware binds the caller and their active roles for the request
  (`kernel.events.bind_actor`): every outbox event the caller causes, from any module,
  records them as `actorRoles` (always overwritten, never claimed for another actor), so
  each audit record shows the roles at that moment. API code writes outbox events with
  `session.add`, never a Core insert (the hook sees ORM objects only;
  `tests/kernel/test_outbox_writes.py`).
- **The directory follows the IdP** (`directory.py`). Every validated ID token (sign-in,
  step-up, refresh) writes the person's known realm roles to `users.roles` and the token's
  time to `users.roles_synced_at`, in system scope; a newer sync is never overwritten by
  an older token. A change of the roles is one `directory.roles_synced` record (actor
  KNOTS; `rolesAdded`, `rolesRemoved`, `source`). A person KNOTS does not know yet gets a
  directory row. A database failure only logs `auth.roles_sync_unavailable`.
- **Groups and clearance** (CF-001, ADR 0017 C12). A `RoleSync` that carries
  `DirectoryFacts` (the token's IdP groups and clearance claim) also writes
  `users.group_ids`, `users.clearance` and `users.groups_synced_at`, under the same rules
  (newest token wins, hourly confirmation). A change is one `directory.groups_synced`
  record (actor KNOTS; `groupIds`, `groupsAdded`, `groupsRemoved`, `clearance`,
  `clearanceBefore`, `source`, `sessionId`; `vibesoar_contracts.config.DirectoryGroupsSynced`).
  The impact report and point-in-time reconstruction read these facts; a request's teams
  and clearance always come from its session. The sign-in does not pass the facts yet
  (`lifecycle.sync_directory`, a contract change of CF-001), so nothing is written today.
- **Policy version.** Every outbox event written inside a request that the middleware
  bound to its caller (or under a bound version, `kernel.events.bind_policy_version`)
  carries `policyVersion`, the RBAC version in force (`"code"` until CF-021 loads versioned
  rules), always overwritten, so every audit record of a request names the rules that
  decided (`tests/kernel/test_policy_version.py`, `tests/auth/test_policy_version_records.py`).
  The sign-in itself runs before its caller is bound; CF-021 binds the version for every
  request and worker task.
- **Background authority** (an automation's enabler, a flow's promoter, routed approvers)
  is checked against eligibility in the directory, not against activations (R5), so a
  standing rule does not stop when its enabler's activation expires. The enabler check
  and portal routing use `vibesoar_policy.roles.standing_roles`: a role the IdP has not
  confirmed for 30 days no longer counts. **Gap:** the IdP is not polled (no admin API
  client), so someone who never signs in again keeps the roles KNOTS last saw until that
  bound; a flow's promoter check (`flows/service.py`) still reads `users.roles` as is.

The routes are in `vibesoar_api.roles` (see its README).

## Step-up for privileged actions

```python
from vibesoar_api.auth import require_step_up

@router.post("/tickets/{ticketId}/access-sessions")
async def connect(principal: Annotated[Principal, Depends(require_step_up(300))]) -> ...:
```

Without a step-up in the last `max_age_seconds` the dependency answers
`401 step_up_required` with `details.stepUpUrl` (`/api/v1/auth/step-up`) and
`details.maxAgeSeconds`. The step-up endpoint sends the user to the IdP with `prompt=login`
and `max_age=0`. The callback checks the same `sub`, a fresh `auth_time` and MFA, stamps
`stepUpAt` and rotates the session token. It works with an overridden `get_principal` in other
modules' tests (set `step_up_at` on the test principal).

## Audit and logs

Every login, rejection, step-up, logout, session expiry and eligibility change is one
structlog line and one outbox event (`auth.*`, aggregate `user`) for the audit trail. Payloads hold only the user id,
the public session id and a reason code (`auth.logout`: `idpLogout`, `idpSessionEnded`). These events have no ticket, so no activity entry.

## Settings (`VIBESOAR_` prefix)

`OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` (only for a confidential client; the
demo client is public with PKCE), `OIDC_REDIRECT_URI`, `OIDC_POST_LOGOUT_REDIRECT_URI`,
`OIDC_SCOPES` (`offline_access` is refused), `AUTH_WEB_BASE_URL`,
`AUTH_MFA_AMR_VALUES` and `AUTH_MFA_ACR_VALUES` (single-factor values such as `pwd`, `kba`
or acr `0`/`1` are refused), `AUTH_ELIGIBILITY_REFRESH_SECONDS`,
`AUTH_ELIGIBILITY_MAX_STALE_SECONDS`, `AUTH_ELIGIBILITY_REFRESH_TIMEOUT_SECONDS`,
`AUTH_ELIGIBILITY_RETRY_SECONDS`, `AUTH_IDP_LOGOUT_TIMEOUT_SECONDS`. URLs must use https except on 127.0.0.1/localhost (NFR-09).

### Demo stacks without one-time codes

`AUTH_DEMO_PASSWORD_ONLY=true` accepts password-only sign-in and step-up on a **demo**
stack such as the homelab kit. It is refused at start-up unless:

- `AUTH_DEMO_PASSWORD_ONLY_ACK=mfa-off-demo-only` is set too, and
- the issuer, the web URL and the post-logout URL use a host no public DNS resolves:
  `localhost`, `*.localhost`, `*.home.arpa`, `*.internal`, `*.lan`, `*.test`, or a
  loopback or private IP (`AUTH_DEMO_PASSWORD_ONLY_HOSTS`, a JSON list of `fnmatch`
  patterns, replaces the names).

Any `VIBESOAR_ENVIRONMENT` is allowed (the homelab kit runs `production` on
`knots.home.arpa`). While it is on: such sign-ins are `demo-no-mfa` in the session and
reason `demo_no_mfa` on the auth events, the API logs `auth.demo_password_only` at
start-up, `/readyz` answers `"demoPasswordOnly": true`, the gauge
`vibesoar_auth_demo_password_only` is `1`, and `getMe.demoPasswordOnly` is `true` for
**every** session (also one that used a code), so the UI's notice always shows. Never
where real data is processed.

## Tests

`apps/api/tests/auth/` runs against a fake IdP behind `httpx.MockTransport` that signs tokens
with a per-test RSA key, enforces PKCE and rotates refresh tokens. No Keycloak needed.
`test_role_activation.py` adds a scratch PostgreSQL (`roles_db.py`) for the activation
store, the directory sync and the audit chain. `test_role_review.py` holds the
regressions of the LV-040 security review (RR-1 to RR-9).
