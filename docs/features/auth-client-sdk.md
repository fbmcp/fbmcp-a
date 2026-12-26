# `Fbmcp.Auth.Client` SDK

`Fbmcp.Auth.Client` (`src/Fbmcp.Auth.Client`) is the shared .NET 10 library referenced by authenticated backend services in `fbmcp-suite`. It wires ASP.NET Core authentication and authorization to `fbmcp-a`, caches introspection and token-exchange responses, and attaches exchanged bearer tokens to outbound HTTP clients.

## Registration (`AddFbmcpAuth`)

Services call `builder.Services.AddFbmcpAuth(builder.Configuration, configure?)` (`AuthServiceCollectionExtensions.cs`). This registers:

1. **`AuthOptions`** bound to the `Auth` configuration section (with optional `configure` delegate) and validated on startup (`ValidateOnStart()`):
   - `Auth:ServiceUrl` — required `Uri` (e.g. `http://fbmcp-a:5120`).
   - `Auth:ServiceSecret` — required non-empty shared secret (`X-Fbmcp-Auth-Secret`).
   - `Auth:Audience` — required non-empty expected audience for this service (e.g. `fbmcp-c`, `fbmcp-crud`, `fbmcp-mcp`).
   - `Auth:Timeout` — `TimeSpan`, default `5` seconds.
   - `Auth:CacheTtl` — `TimeSpan`, default `60` seconds.
   - `Auth:ChallengeScheme` — optional `string`; when `null`, defaults to `"FbmcpAuth"`. MCP servers set this to their own challenge scheme so `401` responses include RFC 9728 protected resource metadata.
2. **Core services**: `IMemoryCache`, `IHttpContextAccessor`, typed `HttpClient` for `AuthApiClient` (`BaseAddress = ServiceUrl`, `Timeout = Timeout`), and transient `IAuthTokenService` (`AuthTokenService`).
3. **Authentication scheme**: Registers `FbmcpAuthHandler` under scheme `"FbmcpAuth"` as `DefaultAuthenticateScheme`, and `ChallengeScheme ?? "FbmcpAuth"` as `DefaultChallengeScheme`.
4. **Authorization policies (`AuthPolicies`)**:
   - `viewer`: requires any of `viewer`, `operator`, `admin`.
   - `operator`: requires `operator` or `admin`.
   - `admin`: requires `admin`.

## Incoming Request Authentication (`FbmcpAuthHandler`)

`FbmcpAuthHandler` (`FbmcpAuthHandler.cs`) handles bearer authentication on incoming requests:

1. Extracts the bearer token using `AuthTokens.Bearer(Request)` (case-insensitive `"Bearer "` prefix, trimmed).
2. If no bearer token is present, returns `AuthenticateResult.NoResult()`.
3. Calls `AuthApiClient.IntrospectAsync(token, Context.RequestAborted)`.
   - On `AuthServiceException`, logs a warning (`"fbmcp-a could not check a token: {Reason}"`) and returns `AuthenticateResult.Fail("the auth service is unavailable")`.
   - On `null` (inactive/invalid token), returns `AuthenticateResult.Fail("unknown, expired or foreign token")`.
4. Builds a `ClaimsIdentity` (`SchemeName = "FbmcpAuth"`, `NameClaimType = "preferred_username"`, `RoleClaimType = "role"`) with:
   - `sub` = `user.UserId`
   - `preferred_username` = `user.UserName`
   - `role` = one claim per distinct role in `user.Roles`
   - `fbmcp_workspace` = one claim per distinct workspace in `user.Workspaces` (case-insensitive deduplication), when present.

Endpoints can read the resolved identity from `ClaimsPrincipal` via `principal.User()`, which returns an `AuthUser`.

## HTTP Client (`AuthApiClient`)

`AuthApiClient` (`AuthApiClient.cs`) wraps `fbmcp-a`'s endpoints and is marked `virtual` on its public methods for testability:

| Method | Target Endpoint | Caching and Fallback Behavior |
| --- | --- | --- |
| `IntrospectAsync(token, ct)` | `POST internal/v1/introspect` | Rejects empty tokens or tokens > 16 KB (`null`). Sends `{ token, audience = AuthOptions.Audience }`. Caches active `AuthUser` under `intro:<Audience>:<SHA256(token)>` for `AuthOptions.CacheTtl`. Removes cache entry on `active: false`. If `fbmcp-a` throws `AuthServiceException` while a cached entry exists, returns the cached `AuthUser` as an outage fallback. |
| `MeAsync(token, ct)` | `GET v1/me` | Sends `Authorization: Bearer <token>` (no shared secret header). Returns `AuthUser` or throws `AuthServiceException` on `401`/`403`, non-2xx, or network failure. |
| `ExchangeAsync(subjectToken, audience, ct)` | `POST internal/v1/exchange` | Caches exchanged token under `tx:<audience>:<SHA256(subjectToken)>` for `expiresIn - 30s` (when > 0). |
| `UserNamesAsync(userIds, ct)` | `POST internal/v1/users` | Short-circuits to `[]` if `userIds` is empty. Returns `AuthUserName` entries for existing users. |

All `/internal/v1/*` requests sent by `AuthApiClient.SendAsync` include the `X-Fbmcp-Auth-Secret` header (`AuthApiClient.SecretHeader`). Transport failures (`HttpRequestException`), request timeouts (`TaskCanceledException` when caller `ct` was not canceled), `401`/`403`, non-2xx status codes, and malformed or empty JSON responses are converted into `AuthServiceException` with sanitized messages that never include tokens or secrets.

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
