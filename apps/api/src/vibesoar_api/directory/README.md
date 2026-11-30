# Directory (`vibesoar_api.directory`)

Display names for the people pickers and lists (assignee filter and column), from the directory cache (`users`).

| Operation | Route | Notes |
|---|---|---|
| `listUsers` | `GET /users` | Active people as `UserSummary` (`id`, `displayName`), by ID. `q` (2 to 100 characters) matches the ID or the name, case-insensitive, `%` and `_` literal; `groupId` limits to a team's members; keyset `cursor` (the last ID) and `limit` (1 to 200, default 50) |

- **Staff only:** a caller with a business role (`vibesoar_policy.classification.has_business_role`). An `employee` without one, and `platform_admin`, answer `403 no_rule`.
- **Names and IDs only:** no roles, teams, managers or activity, so the directory cannot be used to map who approves what. Inactive people are never listed.
- **Direct reports** (`direct_reports`): `getMe` returns `directReports` for an `employee`, the active people whose line manager (`users.manager_id`) the caller is, for the portal's "a person I manage". A database error leaves the list empty instead of failing the session (NFR-12).

Read-only, so no audit record and no activity entry. Tests: `apps/api/tests/portal/test_catalogs.py`.
