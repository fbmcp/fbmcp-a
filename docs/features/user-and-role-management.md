# User and Role Management

`fbmcp-a` exposes portal endpoints under `/v1/*` for identity lookup, user search, role administration, and service-account inspection, plus an internal batch user-name lookup endpoint at `/internal/v1/users`. All user and role data is stored in Keycloak and accessed through `KeycloakAdminClient`.

## Role Hierarchy and Claims Model (`AuthUser.cs`)

Suite roles are client roles defined on the `fbmcp-a` Keycloak client (`AuthRoles.Client = "fbmcp-a"`):

| Role | Constant | Implied Roles (`AuthRoles.Implied`) |
| --- | --- | --- |
| `member` | `AuthRoles.Member` | `["member"]` |
| `viewer` | `AuthRoles.Viewer` | `["member", "viewer"]` |
| `operator` | `AuthRoles.Operator` | `["member", "viewer", "operator"]` |
| `admin` | `AuthRoles.Admin` | `["member", "viewer", "operator", "admin"]` |

`AuthRoles` provides:

- `All`: ordered list `["member", "viewer", "operator", "admin"]` (weakest to strongest).
- `IsKnown(role)`: returns `true` only for these four.
- `Implied(role)`: returns the roles implied by `role`, or empty for unknown values.
- `Strongest(roles)`: returns the strongest known role in the sequence, or `null`.
- `Weakest(roles)`: returns the weakest role that implies every role in the sequence, or `null` if any role is unknown or the sequence is empty.

`AuthUser` carries `UserId`, `UserName`, `Roles`, and optional `Workspaces`, with helpers:

- `HasRole(role)`: exact ordinal membership check in `Roles`.
- `AllowsWorkspace(workspace)`: returns `true` when `Workspaces` is `null` or empty (unrestricted), or contains `workspace` case-insensitively.

## Portal Endpoints (`/v1/*`)

All `/v1/*` routes need a user's token that is good for the service that sends it, checked as in [token-introspection.md](./token-introspection.md) (`UserTokenHandler`). `Endpoints.Calls` names the permission of each route; a route that is not listed there is refused.

### `GET /v1/me` (`getMe`)

- **Authorization**: Any authenticated user, also without a role.
- **Response (`200 OK`, `MeDto`)**: `{ userId, userName, roles, permissions, workspaces }` built from `ClaimsPrincipal.User()`. `permissions` is what `Permissions.Of` gives for the roles; the portal shows its menu by it.

### `GET /v1/users` (`listUsers`)

- **Authorization**: `users.search`.
- **Query parameters**:
  - `q` (optional `string`): case-insensitive substring search forwarded to Keycloak (`search=`).
  - `max` (optional `int`, default `20`): clamped to `1..100` in `KeycloakAdminClient.SearchUsersAsync`.
- **Response (`200 OK`, `UserDto[]`)**: `[ { userId, name } ]`.
- **Error (`502 Bad Gateway`)**: ProblemDetails on `KeycloakAdminException`.

### `GET /v1/users/{userId}/roles` (`getUserRoles`)

- **Authorization**: `users.manage` (role `admin`).
- **Response (`200 OK`, `string[]`)**: User's known `fbmcp` roles ordered by `AuthRoles.All`.
- **Errors**: `404 Not Found` if Keycloak returns `404` for `userId`; `502 Bad Gateway` for other Keycloak Admin API failures.

### `PUT /v1/users/{userId}/roles` (`setUserRoles`)

- **Authorization**: `users.manage`.
- **Request body (`SetRolesRequest`)**: `{ "roles": ["operator"] }`. Passing `null` or `[]` clears all known `fbmcp` roles.
- **Validation**: Every entry is checked with `AuthRoles.IsKnown`. Any unknown role returns `400 Bad Request` (`ValidationProblem` on field `roles`).
- **Behavior**:
  - Deduplicates requested roles (`StringComparer.Ordinal`).
  - Fetches available roles on `Keycloak:RolesClient` and the user's current client role mappings.
  - Posts requested roles to `users/{userId}/role-mappings/clients/{clientUuid}` and deletes only known `fbmcp` roles that are no longer in the requested set (non-`fbmcp` roles are not removed).
  - Re-reads and returns the user's updated `fbmcp` roles (`200 OK`, `string[]`).
- **Errors**: `404 Not Found` if the user does not exist; `400 Bad Request` (`ValidationProblem`) on bad request; `502 Bad Gateway` on other Keycloak errors.

### `GET /v1/clients/service-accounts` (`listServiceAccounts`)

- **Authorization**: `users.manage`.
- **Behavior**: Fetches up to 200 clients from Keycloak (`clients?max=200`), filters to clients with `serviceAccountsEnabled == true`, resolves each client's service-account user (`clients/{id}/service-account-user`) and that user's `fbmcp` roles, and sorts the result by `clientId` (`StringComparer.Ordinal`).
- **Response (`200 OK`, `ServiceAccountDto[]`)**: `[ { clientId, name, enabled, userId, roles } ]`.
- **Error (`502 Bad Gateway`)**: ProblemDetails on `KeycloakAdminException`.

## Accounts (`/internal/v1/accounts/*`)

Only `fbmcp-accounts` may call these (`AccountEndpoints.cs`, `KeycloakAccounts.cs`). Each checks by itself whether the account is one that may be changed:

| Path | What it does |
| --- | --- |
| `/find`, `/read` | An account by email address or by id: whether it has a password and a second step, and whether it is an admin's. `204` when there is none |
| `/create` | Makes an account without a password, and has Keycloak send the link to set it up |
| `/remove-unfinished` | Removes an account that has no password |
| `/reset-factor` | Removes the second step and the recovery codes, ends the sessions, and sends a link to set up an authenticator app and new codes. Never for an admin |
| `/close` | Blocks an account and ends its sessions. Never that of staff |
| `/remove-closed` | Removes an account that was closed before |
| `/events` | What Keycloak's log of sign-ins has about a user, 500 entries at a time (`skip`) |

## Internal Endpoint (`/internal/v1/users`)

- **Route**: `POST /internal/v1/users` (`listUserNames`)
- **Authentication**: The certificate of `fbmcp-c`, the only service that may look up names.
- **Request body (`UsersRequest`)**: `{ "ids": ["user-alice", "user-carol"] }`.
- **Behavior**: Iterates up to 200 non-empty IDs, queries `users/{id}` in Keycloak, omits IDs that return `404`, and returns the existing users.
- **Response (`200 OK`, `UsersResponse`)**: `{ "users": [ { "userId": "...", "name": "..." } ] }`.
- **Error (`502 Bad Gateway`)**: ProblemDetails on `KeycloakAdminException`.

## Ending a Session (`/internal/v1/sessions/end`)

`POST /internal/v1/sessions/end` with `{ "userId": "...", "sessionId": "..." }` ends a session at Keycloak. Only `fbmcp-gateway` may call it. The answer is `{ "found": false }` when the user has no such session. Every token made in the session stops counting at once.

## Keycloak Admin API Client (`KeycloakAdminClient`)

`KeycloakAdminClient` (`src/Fbmcp.Auth/KeycloakAdminClient.cs`) implements `IKeycloakAdmin` as a typed `HttpClient`:

- **Base address**: `KeycloakOptions.ResolvedAdminUrl()` — uses `Keycloak:AdminUrl` when set, otherwise rewrites `{Authority}` from `/realms/{Realm}` to `/admin/realms/{Realm}`.
- **Timeout**: `15` seconds.
- **Authentication**: Requests a `client_credentials` token for `Keycloak:ClientId` and the service's certificate from `ResolvedTokenEndpoint()` and caches it in `IMemoryCache` under `kc:service-token` for `expires_in - 30s` (when positive).
- **Roles client UUID lookup**: Resolves the Keycloak internal UUID of `Keycloak:RolesClient` via `GET clients?clientId=<RolesClient>` and stores it in `_clientUuid` for the instance lifetime. Throws `KeycloakAdminException` (`424 FailedDependency`) if the client does not exist in the realm.
- **User display name fallback**: Uses Keycloak `username` if non-empty, otherwise `id`, otherwise `"unknown"`.

## Tests

Covered in `tests/Fbmcp.Auth.Tests/ApiTests.cs` (`Me_returns_the_user_and_their_roles`, `Users_are_searched_by_name`, `An_admin_reads_and_sets_roles_but_a_viewer_does_not`, `An_unknown_role_is_a_field_error`, `An_unknown_user_is_not_found`, `User_names_are_returned_for_the_ids_that_exist`, `Service_accounts_endpoint_is_admin_only`) and `tests/Fbmcp.Auth.Tests/RoleTests.cs`.

## The caller's own account

Two internal calls are about the user whose token the calling service sends. Only the services that `Paths` names may make them.

- `POST /internal/v1/own/email` (`getOwnEmail`): the email address that the user has confirmed, or none.
- `POST /internal/v1/own/become-owner` (`becomeOwner`): gives a `member` the role `viewer`. It changes nothing for anyone with a stronger role, and no call can raise somebody further.

## Separate users

`Access:SeparateUsers` (default `false`) is for a realm whose users are strangers to each other. With `true`, a `viewer` has neither `users.search` nor `operations.read`, so `GET /v1/users` answers `403` to them. `GET /v1/me` is unchanged.
