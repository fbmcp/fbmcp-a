# `Fbmcp.Auth.Client` SDK

`Fbmcp.Auth.Client` (`src/Fbmcp.Auth.Client`) is the shared .NET 10 library referenced by authenticated backend services in `fbmcp-suite`. It wires ASP.NET Core authentication and authorization to `fbmcp-a`, ends open answers when access ends, and attaches exchanged bearer tokens to outbound HTTP clients.

## Registration (`AddFbmcpAuth`)

Services call `builder.Services.AddFbmcpAuth(builder.Configuration, configure?)` (`AuthServiceCollectionExtensions.cs`). This registers:

1. **`AuthOptions`** bound to the `Auth` configuration section (with optional `configure` delegate) and validated on startup (`ValidateOnStart()`):
   - `Auth:ServiceUrl` — required `Uri` (e.g. `https://fbmcp-a:5120`).
   - `Auth:Audience` — required non-empty expected audience for this service (e.g. `fbmcp-c`, `fbmcp-crud`, `fbmcp-mcp`).
   - `Auth:Timeout` — `TimeSpan`, default `5` seconds.
   - `Auth:ChallengeScheme` — optional `string`; when `null`, defaults to `"FbmcpAuth"`. MCP servers set this to their own challenge scheme so `401` responses include RFC 9728 protected resource metadata.
2. **Core services**: `IMemoryCache`, `IHttpContextAccessor`, typed `HttpClient` for `AuthApiClient` that shows the service's certificate ([service-identity.md](./service-identity.md)) (`BaseAddress = ServiceUrl`, `Timeout = Timeout`), and transient `IAuthTokenService` (`AuthTokenService`).
3. **Authentication scheme**: Registers `FbmcpAuthHandler` under scheme `"FbmcpAuth"` as `DefaultAuthenticateScheme`, and `ChallengeScheme ?? "FbmcpAuth"` as `DefaultChallengeScheme`.
4. **Permission policies**: one policy per permission in `Permissions.All`, named like the permission, plus `signed-in` (any valid token) and `refused` (nobody).

## Permissions (`Permissions.cs`, `PermissionAuthorization.cs`)

A permission names one thing a user may do. `Permissions.Of(roles, separateUsers)` is the only place that turns roles into permissions. A role that is not known gives none.

| Role | Permissions |
| --- | --- |
| `member` | `records.use` |
| `viewer` with `Access:SeparateUsers=true` | the above, `data.read`, `own.manage`, `records.share`, `assistant.use` |
| `viewer` | the above, `operations.read`, `users.search` |
| `operator` | the viewer's (without separate users), `operations.manage`, `support.use` |
| `admin` | all: also `administration.use`, `workflows.manage`, `agents.manage`, `detection.manage`, `hygiene.manage`, `reports.schedule`, `alerting.manage`, `ai.manage`, `licenses.manage`, `audit.read`, `usage.read`, `users.manage`, `personal.read` |

`member` is for people who made an account only to help with the records of somebody else. Which records, and what they may do with them, is decided by the service that keeps them.

- `group.RequirePermissions(byOperation)` asks for a permission on every call of a route group, by operation id. A call that is not in the map is refused to everyone. A call in the group that allows anonymous callers stops the start.
- `principal.May(permission, separateUsers)` answers the same question inside an endpoint.
- `configuration.SeparateUsers()` reads `Access:SeparateUsers`.

### A Recent Sign-In (`RecentSignIn.cs`)

`support.use` lets staff look at records whose owner allowed it. The service that keeps the records checks that.

A change that asks for an admin's permission, for `support.use` or for `records.share` (inviting others to one's own records) also needs a sign-in, with password and second step, of the last 15 minutes. Reading does not. Without it the answer is `403` with `X-Fbmcp-Refused: confirm`, and the portal asks the user to sign in again.

This holds for calls through the gateway and the proxy. Calls of `fbmcp-admin` pass, because it answers on its own computer only and cannot ask for a new sign-in. So does the account of a program, which never signs in and does not come through the portal.

## Incoming Request Authentication (`FbmcpAuthHandler`)

`FbmcpAuthHandler` (`FbmcpAuthHandler.cs`) handles bearer authentication on incoming requests:

1. Extracts the bearer token using `AuthTokens.Bearer(Request)` (case-insensitive `"Bearer "` prefix, trimmed).
2. If no bearer token is present, returns `AuthenticateResult.NoResult()`.
3. Calls `AuthApiClient.IntrospectAsync(token, Context.RequestAborted)`.
   - On `AuthServiceException`, logs a warning (`"fbmcp-a could not check a token: {Reason}"`) and returns `AuthenticateResult.Fail("the auth service is unavailable")`.
   - On `null` (inactive/invalid token), returns `AuthenticateResult.Fail("unknown, expired or foreign token")`.
4. Refuses a token that `fbmcp-a` made for services when it arrives through the proxy, and logs an error: someone took it from a service.
5. Watches the request (`LiveAccess`). While an answer is still being sent, it asks again every 10 seconds, and cuts the answer when the token no longer counts. For calls from the gateway, the gateway does this.
6. Builds a `ClaimsIdentity` (`SchemeName = "FbmcpAuth"`, `NameClaimType = "preferred_username"`, `RoleClaimType = "role"`) with:
   - `sub` = `user.UserId`
   - `preferred_username` = `user.UserName`
   - `role` = one claim per distinct role in `user.Roles`
   - `fbmcp_workspace` = one claim per distinct workspace in `user.Workspaces` (case-insensitive deduplication), when present.

Endpoints can read the resolved identity from `ClaimsPrincipal` via `principal.User()`, which returns an `AuthUser`.

## HTTP Client (`AuthApiClient`)

`AuthApiClient` (`AuthApiClient.cs`) wraps `fbmcp-a`'s endpoints and is marked `virtual` on its public methods for testability:

| Method | Target Endpoint | Caching and Fallback Behavior |
| --- | --- | --- |
| `IntrospectAsync(token, ct)` | `POST internal/v1/introspect` | Rejects empty tokens or tokens > 16 KB (`null`). Sends `{ token, audience = AuthOptions.Audience }`. The answer is never kept, so a sign-out, a removed user or a changed role counts from the next request. Throws `AuthServiceException` when `fbmcp-a` cannot answer. |
| `MeAsync(token, ct)` | `GET v1/me` | Sends `Authorization: Bearer <token>`. Returns `AuthUser` or throws `AuthServiceException` on `401`/`403`, non-2xx, or network failure. |
| `ExchangeAsync(subjectToken, audience, ct)` | `POST internal/v1/exchange` | Caches exchanged token under `tx:<audience>:<SHA256(subjectToken)>` for `expiresIn - 30s` (when > 0). |
| `EndSessionAsync(userId, sessionId, ct)` | `POST internal/v1/sessions/end` | Ends a session of the user. Only the gateway may. |
| `UserNamesAsync(userIds, ct)` | `POST internal/v1/users` | Short-circuits to `[]` if `userIds` is empty. Returns `AuthUserName` entries for existing users. |

`fbmcp-a` knows the service by its certificate. Transport failures (`HttpRequestException`), request timeouts (`TaskCanceledException` when caller `ct` was not canceled), `401`/`403`, non-2xx status codes, and malformed or empty JSON responses are converted into `AuthServiceException` with sanitized messages that never include tokens or secrets.

## Outbound Token Exchange (`FbmcpAuthTokenHandler` and `IAuthTokenService`)

Services calling downstream services register an outbound token-exchange handler on their typed `HttpClient`:

```csharp
builder.Services.AddHttpClient<DownstreamClient>(...)
    .AddFbmcpAuthTokenHandler("fbmcp-c");
```

`FbmcpAuthTokenHandler` (`FbmcpAuthTokenHandler.cs`) is a `DelegatingHandler` that:

1. Reads the incoming request's bearer token from `IHttpContextAccessor` via `AuthTokens.Bearer(http.Request)`.
2. Throws `AuthServiceException("No signed-in user on this request.")` if no bearer token is present, preventing accidental anonymous outbound calls.
3. Calls `AuthApiClient.ExchangeAsync(subject, audience, cancellationToken)`.
4. Sets `Authorization: Bearer <exchanged-token>` on the outbound `HttpRequestMessage`.

Code that already holds a subject token outside an `HttpClient` pipeline (such as tool runners in `fbmcp-assist`) can inject `IAuthTokenService` and call `ForAudienceAsync(subjectToken, audience, ct)`.

## Internal Visibility for Tests

`Fbmcp.Auth.Client.csproj` exposes internal types (such as `FbmcpAuthHandler` and `AuthTokenService`) via `InternalsVisibleTo` to `Fbmcp.Auth.Tests`, `Fbmcp.Api.IntegrationTests`, `Fbmcp.Api.Tests`, `Fbmcp.Query.Tests`, `Fbmcp.Admin.Tests`, and `Fbmcp.Assist.Tests`.
