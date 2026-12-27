# User and Role Management

`fbmcp-a` exposes portal endpoints under `/v1/*` for identity lookup, user search, role administration, and service-account inspection, plus an internal batch user-name lookup endpoint at `/internal/v1/users`. All user and role data is stored in Keycloak and accessed through `KeycloakAdminClient`.

## Role Hierarchy and Claims Model (`AuthUser.cs`)

Suite roles are client roles defined on the `fbmcp-a` Keycloak client (`AuthRoles.Client = "fbmcp-a"`):

| Role | Constant | Implied Roles (`AuthRoles.Implied`) |
| --- | --- | --- |
| `viewer` | `AuthRoles.Viewer` | `["viewer"]` |
| `operator` | `AuthRoles.Operator` | `["viewer", "operator"]` |
| `admin` | `AuthRoles.Admin` | `["viewer", "operator", "admin"]` |

`AuthRoles` provides:

- `All`: ordered list `["viewer", "operator", "admin"]` (weakest to strongest).
- `IsKnown(role)`: returns `true` only for `viewer`, `operator`, or `admin`.
- `Implied(role)`: returns the roles implied by `role`, or empty for unknown values.
- `Strongest(roles)`: returns the strongest known role in the sequence, or `null`.
- `Weakest(roles)`: returns the weakest role that implies every role in the sequence, or `null` if any role is unknown or the sequence is empty.

`AuthUser` carries `UserId`, `UserName`, `Roles`, and optional `Workspaces`, with helpers:

- `HasRole(role)`: exact ordinal membership check in `Roles`.
- `AllowsWorkspace(workspace)`: returns `true` when `Workspaces` is `null` or empty (unrestricted), or contains `workspace` case-insensitively.

## Portal Endpoints (`/v1/*`)

All `/v1/*` routes require a valid JWT Bearer token accepted by `Fbmcp.Auth`'s `JwtBearer` middleware (`ValidIssuer = Keycloak:Authority`, `ValidAudiences = Keycloak:Audiences`, roles populated in `OnTokenValidated` from `resource_access.<RolesClient>.roles`) and apply the `"portal"` CORS policy.

### `GET /v1/me` (`getMe`)

- **Authorization**: Any authenticated user.
- **Response (`200 OK`, `MeDto`)**: `{ userId, userName, roles, workspaces }` built from `ClaimsPrincipal.User()`.

### `GET /v1/users` (`listUsers`)

- **Authorization**: Any authenticated user.
- **Query parameters**:
  - `q` (optional `string`): case-insensitive substring search forwarded to Keycloak (`search=`).
  - `max` (optional `int`, default `20`): clamped to `1..100` in `KeycloakAdminClient.SearchUsersAsync`.
- **Response (`200 OK`, `UserDto[]`)**: `[ { userId, name } ]`.
- **Error (`502 Bad Gateway`)**: ProblemDetails on `KeycloakAdminException`.

### `GET /v1/users/{userId}/roles` (`getUserRoles`)

- **Authorization**: `admin` policy (`AuthPolicies.Admin`, requires role `admin`).
- **Response (`200 OK`, `string[]`)**: User's known `fbmcp` roles ordered by `AuthRoles.All`.
- **Errors**: `404 Not Found` if Keycloak returns `404` for `userId`; `502 Bad Gateway` for other Keycloak Admin API failures.

### `PUT /v1/users/{userId}/roles` (`setUserRoles`)

- **Authorization**: `admin` policy.
- **Request body (`SetRolesRequest`)**: `{ "roles": ["operator"] }`. Passing `null` or `[]` clears all known `fbmcp` roles.
- **Validation**: Every entry is checked with `AuthRoles.IsKnown`. Any unknown role returns `400 Bad Request` (`ValidationProblem` on field `roles`).
- **Behavior**:
  - Deduplicates requested roles (`StringComparer.Ordinal`).
  - Fetches available roles on `Keycloak:RolesClient` and the user's current client role mappings.
  - Posts requested roles to `users/{userId}/role-mappings/clients/{clientUuid}` and deletes only known `fbmcp` roles that are no longer in the requested set (non-`fbmcp` roles are not removed).
  - Re-reads and returns the user's updated `fbmcp` roles (`200 OK`, `string[]`).
- **Errors**: `404 Not Found` if the user does not exist; `400 Bad Request` (`ValidationProblem`) on bad request; `502 Bad Gateway` on other Keycloak errors.

### `GET /v1/clients/service-accounts` (`listServiceAccounts`)

- **Authorization**: `admin` policy.
- **Behavior**: Fetches up to 200 clients from Keycloak (`clients?max=200`), filters to clients with `serviceAccountsEnabled == true`, resolves each client's service-account user (`clients/{id}/service-account-user`) and that user's `fbmcp` roles, and sorts the result by `clientId` (`StringComparer.Ordinal`).
- **Response (`200 OK`, `ServiceAccountDto[]`)**: `[ { clientId, name, enabled, userId, roles } ]`.
- **Error (`502 Bad Gateway`)**: ProblemDetails on `KeycloakAdminException`.

## Internal Endpoint (`/internal/v1/users`)

- **Route**: `POST /internal/v1/users` (`listUserNames`)
- **Authentication**: `X-Fbmcp-Auth-Secret` header (`InternalSecretFilter`).
- **Request body (`UsersRequest`)**: `{ "ids": ["user-alice", "user-carol"] }`.
- **Behavior**: Iterates up to 200 non-empty IDs, queries `users/{id}` in Keycloak, omits IDs that return `404`, and returns the existing users.
- **Response (`200 OK`, `UsersResponse`)**: `{ "users": [ { "userId": "...", "name": "..." } ] }`.
- **Error (`502 Bad Gateway`)**: ProblemDetails on `KeycloakAdminException`.

## Keycloak Admin API Client (`KeycloakAdminClient`)

`KeycloakAdminClient` (`src/Fbmcp.Auth/KeycloakAdminClient.cs`) implements `IKeycloakAdmin` as a typed `HttpClient`:

- **Base address**: `KeycloakOptions.ResolvedAdminUrl()` — uses `Keycloak:AdminUrl` when set, otherwise rewrites `{Authority}` from `/realms/{Realm}` to `/admin/realms/{Realm}`.
- **Timeout**: `15` seconds.
- **Authentication**: Requests a `client_credentials` token for `Keycloak:ClientId` / `Keycloak:ClientSecret` from `ResolvedTokenEndpoint()` and caches it in `IMemoryCache` under `kc:service-token` for `expires_in - 30s` (when positive).
- **Roles client UUID lookup**: Resolves the Keycloak internal UUID of `Keycloak:RolesClient` via `GET clients?clientId=<RolesClient>` and stores it in `_clientUuid` for the instance lifetime. Throws `KeycloakAdminException` (`424 FailedDependency`) if the client does not exist in the realm.
- **User display name fallback**: Uses Keycloak `username` if non-empty, otherwise `id`, otherwise `"unknown"`.

## Tests

Covered in `tests/Fbmcp.Auth.Tests/ApiTests.cs` (`Me_returns_the_user_and_their_roles`, `Users_are_searched_by_name`, `An_admin_reads_and_sets_roles_but_a_viewer_does_not`, `An_unknown_role_is_a_field_error`, `An_unknown_user_is_not_found`, `User_names_are_returned_for_the_ids_that_exist`, `Service_accounts_endpoint_is_admin_only`) and `tests/Fbmcp.Auth.Tests/RoleTests.cs`.

## Separate users

`Access:SeparateUsers` (default `false`) is for a realm whose users are strangers to each other. With `true`, `GET /v1/users` needs the `operator` or `admin` role and answers `403` to everyone else. `GET /v1/me` is unchanged.
