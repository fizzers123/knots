# Keycloak realm `vibesoar` (LOCAL DEV ONLY)

`import/vibesoar-realm.json` is imported by `make db-up` (`start-dev --import-realm`). Keycloak
skips the import if the realm already exists: delete it in the admin console (or drop the
container) to pick up changes, for example the KNOTS users and the roles `employee` and
`soc_lead` (KN-003).

**Everything in this realm is fictional and for a developer laptop only.** The passwords and
TOTP seeds are published in this repository and protect nothing. Never import this file into
a shared or production Keycloak.

## Users

Realm roles are what a person is eligible for; a KNOTS session starts with the default role only (LV-040).
The default is the user attribute `knots_default_role` if set, else the least privileged
eligible role (`employee`, `analyst_l1`, `analyst_l2`, `incident_responder`, `approver`,
`hr_case_officer`, `legal_counsel`, `soc_lead`, `auditor`, `platform_admin`; the case roles once the
analyst `rbac` version runs); `employee` is always active when eligible. The
person switches the other roles on in the top bar ("Working as", LV-041), with step-up for
`approver`, `incident_responder`, `soc_lead`, `auditor` and `platform_admin`.

| User | Role (eligible) | Group | Clearance | Password |
|---|---|---|---|---|
| `rkeller` | `employee`, `analyst_l1`, `analyst_l2`, `incident_responder` (default `analyst_l2`) | `soc-l2` | confidential | `local-dev-only-rkeller` |
| `avogel` | `analyst_l1` | `soc-l1` | confidential | `local-dev-only-avogel` |
| `msteiner` | `approver` (Network Security), `auditor` (default `approver`; the auditor works alone) | `network-security` | confidential | `local-dev-only-msteiner` |
| `rhuber` | `approver` (business owner) | `finance` | confidential | `local-dev-only-rhuber` |
| `auditor1` | `auditor` | `internal-audit` | confidential | `local-dev-only-auditor1` |
| `admin1` | `platform_admin` | `platform` | internal | `local-dev-only-admin1` |
| `pfrei` | `analyst_l2`, `incident_responder`, `soc_lead` (starts as `analyst_l2`) | `soc-l2`, `soc-leads`, `insider-risk` | confidential | `local-dev-only-pfrei` |
| `kzimmermann` | `soc_lead` | `soc-leads` | confidential | `local-dev-only-kzimmermann` |
| `admin2` | `platform_admin` | `platform` | internal | `local-dev-only-admin2` |
| `jmeier` | `employee` (Finance, the demo's phishing victim) | `finance` | internal | `local-dev-only-jmeier` |
| `tmeyer` | `employee` (new Finance joiner) | `finance` | internal | `local-dev-only-tmeyer` |
| `droth` | `employee` (line manager of `jmeier` and `tmeyer`) | `finance` | internal | `local-dev-only-droth` |
| `nammann` | `employee` (a service owner) | none | internal | `local-dev-only-nammann` |
| `sbrunner` | `approver` (Payments Operations, owner of the payments entitlements) | none | confidential | `local-dev-only-sbrunner` |
| `bfrei` | `analyst_l2` (Vulnerability Management, Network Security) | `network-security`, `vulnerability-management` | confidential | `local-dev-only-bfrei` |
| `lhofer` | `analyst_l1` (IAM, IT Service Desk) | `iam`, `service-desk` | confidential | `local-dev-only-lhofer` |
| `ulehmann` | `employee` (Head of Finance, line manager of `droth`; approves routed requests of his reports) | `finance` | internal | `local-dev-only-ulehmann` |
| `nmarti` | `approver` (DPO of Example Privatbank AG) | `dpo-ch` | confidential | `local-dev-only-nmarti` |
| `abrunold` | `approver` (deputy DPO, four-eyes for `nmarti`) | `dpo-ch` | confidential | `local-dev-only-abrunold` |
| `lschmit` | `approver` (DPO of the EU subsidiary) | `dpo-eu` | cid | `local-dev-only-lschmit` |
| `pwagner` | `approver` (deputy DPO, four-eyes for `lschmit`) | `dpo-eu` | cid | `local-dev-only-pwagner` |
| `hbaer` | `hr_case_officer` (HR Employee Relations: the HR step of insider case reveals, HR referrals) | `hr-er` | confidential | `local-dev-only-hbaer` |
| `ylang` | `legal_counsel` (Legal: the Legal step of reveals, collections, extensions, legal holds) | `legal` | confidential | `local-dev-only-ylang` |
| `mkessler` | `legal_counsel` (Legal: the second counsel, decides the release of a hold Y. Lang asks for) | `legal` | confidential | `local-dev-only-mkessler` |
| `esutter` | `analyst_l2` (Insider Risk: the `cid`-cleared investigator of the insider cases) | `insider-risk` | cid | `local-dev-only-esutter` |

`clearance` is the highest ticket classification the user may see. Only the two DPOs of
`dpo-eu` (AN-046, the user's decision of 2026-11-20) and the Insider Risk investigator
`esutter` (AN-047) have `cid`; otherwise it needs an explicit grant (VS-011). Their `cid` counts only on their team's breaches, where the
analyst `rbac` version gives them `cid.reveal` (`revealByTicketType`); on every other
ticket the policy holds a bound approver at `confidential`
(`vibesoar_policy.classification.ceiling_clearance`). A user who holds no role besides `employee` (and possibly
`platform_admin`) is held at `internal` by the policy whatever the attribute says
(`vibesoar_policy.classification.BUSINESS_ROLES`).

KNOTS (KN-003): `soc_lead` manages automations and shift handovers; two SOC leads exist
so that enabling an automation with actions of risk `medium` or higher (four-eyes) can be
shown. `admin2` exists so that a flow version is promoted to PROD by someone other than
its author (`admin1`). The `employee` users see only the staff portal and their own work
items. The line manager relation (`droth` for `jmeier` and `tmeyer`) lives in the
directory cache of the demo seed (`users.manager_id`), not in the realm. In production the
`employee` role comes from a directory group that contains all staff, so analysts hold it
too; the demo keeps the six original users as they were.

LV-022: `bfrei`, `lhofer` and `ulehmann` got logins so the Playwright operators can act as them: B. Frei works the vulnerabilities and implements firewall changes, L. Hofer works the IAM queue, U. Lehmann (Head of Finance) approves the requests his reports raise for their teams (routed approvals need no extra role: an employee decides only the steps routed to them). Their groups match the seed's teams (`vibesoar_db.seed.demo.org`). A Keycloak that imported the realm before needs recreating for them (see above).

AN-015 (ADR 0028 PD7, PD9): the DPO teams `dpo-ch` and `dpo-eu` are IdP groups with a KNOTS queue (topic `data_protection`). Their members hold `approver` and are in no other team, so the group-bound guard shows on its own: they decide only the breach steps of their own team, never an action run, a JIT session or a request. A breach naming client-identifying data (`cid`) needs a `cid`-cleared assessor: AN-046 gives the `dpo-eu` people `clearance: cid` (the EU subsidiary's breach of SEC-INC-48226 is client-identifying), the `dpo-ch` people stay `confidential` (no Swiss breach of the demo holds CID). A Keycloak that imported the realm before AN-046 needs recreating for the new clearance (knots-test included). A Keycloak that imported the realm before needs recreating for them.

AN-026 (ADR 0029 IR3, IR5, IR7): the case roles `hr_case_officer` and `legal_counsel` are realm roles, and the IdP groups `hr-er` (HR Employee Relations) and `legal` hold their people. H. Baer decides the HR step of a reveal, Y. Lang the Legal step and the legal holds, M. Kessler is the second counsel for a hold's release (four-eyes, never the requester or the orderer). They are in no SOC team and read no other ticket type; a case role is active alone. `hr-er` and `legal` are KNOTS teams whose queues stay empty: an insider case belongs to `insider-risk`, and HR and Legal see a case only while a decision of theirs is pending or they are named on it; the team is who a reveal step names and who is told that a decision waits. Their clearance is `confidential`: they read a `cid` case masked. A Keycloak that imported the realm before needs recreating for them.

AN-047 (ADR 0029 IR1, IR3, the user's decision of 2026-11-20): E. Sutter (`esutter`) is the `cid`-cleared investigator of Insider Risk: `analyst_l2` only, in `insider-risk` only. A case is never classified below its trigger, so the case of SEC-INC-48198 (a `cid` incident) is `cid`, and P. Frei (`confidential`) reads it masked and cannot work it. E. Sutter's `cid` counts only on the insider cases: a person whose teams all own insider risk (`needToKnow.insider.grantedToTeams` of the analyst `rbac` version) is held at `confidential` on every other ticket, the team's own incidents included (`vibesoar_policy.classification.ceiling_clearance`). While no version names the insider teams (the baseline, C14) that limit has nothing to apply to, and she is a plain `cid` analyst of `insider-risk`: a Keycloak that imports her before the analyst version runs gives her that, so the homelab recreates Keycloak for her only after the analyst version is in PROD. A Keycloak that imported the realm before needs recreating for her.

## TOTP (required for everybody)

`make demo-login` prints every user below with their password, roles and the code Keycloak expects right now (`WATCH=1` refreshes every second, `ONLY=rkeller,msteiner` filters). It reads only this realm export and prints only the published `local-dev-only-` values, so on a realm with its own secrets (the homelab) it shows none.

The browser flow `vibesoar-browser` requires password **and** TOTP; there is no way around
the OTP form. Each demo user has a pre-provisioned TOTP credential (HMAC-SHA1, 6 digits,
30 s), so the OTP step really runs on the first login and the ID token carries
`amr: ["pwd", "otp"]`. Add the seed to any authenticator app (base32):

| User | Seed (base32) |
|---|---|
| `rkeller` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNOJVWK3DMMVZA` |
| `avogel` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMF3G6Z3FNQ` |
| `msteiner` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNVZXIZLJNZSXE` |
| `rhuber` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNOJUHKYTFOI` |
| `auditor1` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMF2WI2LUN5ZDC` |
| `admin1` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMFSG22LOGE` |
| `pfrei` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNOBTHEZLJ` |
| `kzimmermann` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNN5GS3LNMVZG2YLONY` |
| `admin2` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMFSG22LOGI` |
| `jmeier` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNJWWK2LFOI` |
| `tmeyer` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNORWWK6LFOI` |
| `droth` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMRZG65DI` |
| `nammann` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNZQW23LBNZXA` |
| `sbrunner` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNONRHE5LONZSXE` |
| `bfrei` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMJTHEZLJ` |
| `lhofer` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNRUG6ZTFOI` |
| `ulehmann` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNOVWGK2DNMFXG4` |
| `nmarti` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNZWWC4TUNE` |
| `abrunold` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMFRHE5LON5WGI` |
| `lschmit` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNRZWG2DNNF2A` |
| `pwagner` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNOB3WCZ3OMVZA` |
| `hbaer` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNBRGCZLS` |
| `ylang` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNPFWGC3TH` |
| `mkessler` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNVVWK43TNRSXE` |
| `esutter` | `NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMVZXK5DUMVZA` |

The raw seed is `local-dev-only-totp-<user>`, so e2e tests can compute codes.
`CONFIGURE_TOTP` is a default required action, so any user added later must enrol. Keycloak
does not report an enrolment as `otp` in `amr`, and the API rejects that first login with
`mfa_required`: enrolment is protected by the password alone. The user signs in again with
the new code.

## Settings that matter

- Sessions: SSO idle 15 min, max 8 h (NFR-03). Access tokens 5 min. Brute force protection on.
- Client `vibesoar`: public, authorization code only, PKCE S256 required, no direct grants,
  no implicit flow. Redirect URI `http://127.0.0.1:8000/api/v1/auth/callback`.
- Mappers on the client put `roles` (realm roles), `groups` (names without path), `clearance`,
  `knots_default_role` (mapper "knots default role", from the user attribute of the same
  name: the role a KNOTS session starts with) and `amr` (from the authenticator references
  `pwd` and `otp`) into the ID token.

## Local development without one-time codes

`make dev-mfa-off` disables the TOTP step in the running realm and writes the git-ignored
`.env.local-dev` with `VIBESOAR_KC_OTP_REQUIREMENT=DISABLED` (kept when the container is
recreated) and `VIBESOAR_AUTH_LOCAL_DEV_SKIP_MFA=true`, so the API accepts password-only
logins. Only `docker compose` and the API in `make dev` read that file; tests do not.
The API refuses that flag unless `VIBESOAR_ENVIRONMENT=local` and all its URLs are local.
Sessions are marked `local-dev-no-mfa`. Restore the default with `make dev-mfa-on`, then
restart the API (`make docker-up` or `make dev`). The e2e suite needs codes switched on.

A demo stack that must run without codes (the homelab, `make homelab-mfa-off`) uses the
API's demo switch instead: `VIBESOAR_AUTH_DEMO_PASSWORD_ONLY=true` with
`VIBESOAR_AUTH_DEMO_PASSWORD_ONLY_ACK=mfa-off-demo-only`, only on demo host names
(`*.home.arpa`, `*.localhost`, ...; LV-040). It accepts password-only sign-ins and step-ups
as `demo-no-mfa`, and the web app shows "Demo: no MFA" next to "DEMO" in the top bar for
every session. `VIBESOAR_AUTH_MFA_AMR_VALUES` never lists `pwd`: the API refuses to start
with it.
