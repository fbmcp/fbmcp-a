# Internal Architecture

`fbmcp-a` is a stateless .NET 10 (`net10.0`) solution with two production projects:

1. `src/Fbmcp.Auth` — ASP.NET Core Minimal API service that wraps Keycloak OIDC metadata, token exchange, and the Keycloak Admin API.
2. `src/Fbmcp.Auth.Client` — Shared library that backend services reference to authenticate incoming requests through `fbmcp-a`, exchange tokens for downstream services, and look up user names.

`fbmcp-a` has no database or persistent state. All state lives in Keycloak; `fbmcp-a` uses in-memory `IMemoryCache` for short-lived token caching and `ConfigurationManager<OpenIdConnectConfiguration>` for OIDC signing key caching.

## Solution and Build Configuration

- `Directory.Build.props` sets `TargetFramework` to `net10.0`, `Nullable=enable`, `ImplicitUsings=enable`, `TreatWarningsAsErrors=true`, `AnalysisLevel=latest-recommended`, `Deterministic=true`, `Version=4.0.0`, and `AspNetPatch=10.0.15`.
- `global.json` pins the SDK to `10.0.100` (`rollForward: latestFeature`).
- `Fbmcp.Auth.csproj` sets `InvariantGlobalization=true`, links `../../shared/StartupIntegrity.cs`, references `Fbmcp.Auth.Client`, and explicitly pins `Microsoft.Bcl.Cryptography` `10.0.16` alongside `Microsoft.AspNetCore.Authentication.JwtBearer`, `Microsoft.AspNetCore.OpenApi`, and `Microsoft.Extensions.Hosting.WindowsServices` (`10.0.15`).
- `Fbmcp.Auth.Client.csproj` uses `Microsoft.AspNetCore.App` framework reference and exposes internals via `InternalsVisibleTo` to `Fbmcp.Auth.Tests`, `Fbmcp.Api.IntegrationTests`, `Fbmcp.Api.Tests`, `Fbmcp.Query.Tests`, `Fbmcp.Admin.Tests`, and `Fbmcp.Assist.Tests`.

## `Fbmcp.Auth` Service Architecture

### Startup Sequence (`Program.cs`)

1. `Fbmcp.Integrity.StartupIntegrity.VerifyOnStartup("fbmcp-a")` runs before the web host builder is created.
2. `WebApplication.CreateBuilder(args)` loads configuration and adds optional `appsettings.Local.json` (`reloadOnChange: true`).
3. `builder.Host.UseWindowsService(o => o.ServiceName = "fbmcp-a")` registers Windows Service lifecycle support.
4. Kestrel caps `MaxRequestBodySize` at `256 * 1024` bytes (256 KB).
5. Startup validation checks:
   - `Auth:ServiceSecret` must be non-empty (`ValidateOnStart()`).
   - `Keycloak:Authority` must be non-empty unless the environment is `Testing`.
6. Middleware pipeline order:
   - `UseExceptionHandler()` + `UseStatusCodePages()` (paired with `AddProblemDetails()`).
   - `UseCors()` (policy `"portal"` applied only to `/v1`).
   - `UseAuthentication()` (JWT Bearer).
   - `UseAuthorization()` (defines policy `admin` requiring role `admin`).
7. Routes mapped:
   - `GET /health` — anonymous health probe returning `{ "status": "ok" }`.
   - `GET /openapi/v1.json` — OpenAPI document for `/v1/*` paths, requiring authorization.
   - `/v1/*` — portal API group (`RequireCors("portal")`, `RequireAuthorization()`).
   - `/internal/v1/*` — service-to-service API group (`AddEndpointFilter<InternalSecretFilter>()`).

### Core Components in `Fbmcp.Auth`

| Component | Responsibility |
| --- | --- |
| `KeycloakOptions` (`KeycloakOptions.cs`) | Binds `Keycloak` config section and resolves `TokenEndpoint`, `MetadataAddress`, and `AdminUrl` from `Authority` when overrides are not set. |
| `KeycloakRoles` (`KeycloakOptions.cs`) | Parses `resource_access.<RolesClient>.roles` JSON from JWT claims and filters to known `AuthRoles` (`viewer`, `operator`, `admin`). |
| `KeycloakTokenValidator` (`KeycloakTokenValidator.cs`) | Implements `ITokenValidator`. Fetches and refreshes OIDC signing keys via `ConfigurationManager<OpenIdConnectConfiguration>` (`keycloak-metadata` `HttpClient`), validates JWT issuer, audience, signature, and lifetime (`ClockSkew = 1 min`, max token length 16 KB), and maps claims to `AuthUser`. |
| `InternalSecretFilter` (`KeycloakTokenValidator.cs`) | Endpoint filter on `/internal/v1/*`. Validates the `X-Fbmcp-Auth-Secret` header against `Auth:ServiceSecret` using `CryptographicOperations.FixedTimeEquals`. Returns `401` ProblemDetails on mismatch. |
| `TokenExchanger` (`TokenExchanger.cs`) | Implements `ITokenExchanger`. Performs RFC 8693 token exchange against Keycloak's token endpoint, requests both the target `audience` and `RolesClient` (when different), and caches results in `IMemoryCache` keyed by audience and SHA-256 hash of `subjectToken` for `expires_in - 30s`. |
| `KeycloakAdminClient` (`KeycloakAdminClient.cs`) | Implements `IKeycloakAdmin`. Uses a typed `HttpClient` (`BaseAddress = ResolvedAdminUrl()`, 15 s timeout) and client-credentials service token (`kc:service-token` cached for `expires_in - 30s`) to search users, fetch user names by ID, list service accounts, and read/replace `RolesClient` role mappings. |
| `Endpoints` (`Endpoints.cs`) | Maps all `/v1/*` and `/internal/v1/*` handlers, translates `KeycloakAdminException` and `AuthBackendException` into HTTP `404`, `400`, or `502` responses. |
| `OpenApiSetup` (`Program.cs`) | Configures document `"v1"`, sets title/version/description, and strips any path not starting with `/v1/`. |

### Authentication Paths Inside `Fbmcp.Auth`

`Fbmcp.Auth` enforces two distinct authentication mechanisms:

1. **Portal routes (`/v1/*`) and `/openapi/v1.json`**: Authenticated by ASP.NET Core `JwtBearer` middleware configured against `Keycloak:Authority` (and optional `Keycloak:MetadataAddress`). `MapInboundClaims` is `false`. `ValidAudiences` comes from `Keycloak:Audiences` (default: `["fbmcp-c", "fbmcp-assist", "fbmcp-a", "fbmcp-mcp", "fbmcp-admin"]`), so a portal token issued for `fbmcp-c` is accepted. In `OnTokenValidated`, `KeycloakRoles.Of` reads `resource_access.<RolesClient>.roles` and adds `role` claims to the `ClaimsIdentity`.
2. **Internal routes (`/internal/v1/*`)**: Not protected by JWT Bearer. Instead, protected by `InternalSecretFilter`, which requires the `X-Fbmcp-Auth-Secret` header to match `Auth:ServiceSecret`. These routes do not enable CORS.

### Caching Summary

| Cache Location | Key Shape | Lifetime | Purpose |
| --- | --- | --- | --- |
| `KeycloakTokenValidator` | `ConfigurationManager` internal | Default OIDC refresh policy | Avoids fetching Keycloak JWKS on every introspection call. |
| `TokenExchanger` (`Fbmcp.Auth`) | `tx:<audience>:<SHA256(subjectToken)>` | `expires_in - 30s` (when > 0) | Reuses exchanged tokens across repeated calls. |
| `KeycloakAdminClient` (`Fbmcp.Auth`) | `kc:service-token` | `expires_in - 30s` (when > 0) | Reuses `fbmcp-a`'s client-credentials token for Keycloak Admin API calls. |
| `KeycloakAdminClient._clientUuid` | Instance field | Instance lifetime (typed `HttpClient` is transient) | Caches the Keycloak internal UUID of `Keycloak:RolesClient`. |
| `AuthApiClient.IntrospectAsync` (`Fbmcp.Auth.Client`) | `intro:<Audience>:<SHA256(token)>` | `Auth:CacheTtl` (default 60 s) | Caches active `AuthUser` results and serves them as fallback if `fbmcp-a` is unreachable. |
| `AuthApiClient.ExchangeAsync` (`Fbmcp.Auth.Client`) | `tx:<audience>:<SHA256(subjectToken)>` | `expires_in - 30s` (when > 0) | Avoids calling `fbmcp-a` `/internal/v1/exchange` for already-exchanged tokens. |

## `Fbmcp.Auth.Client` Library Architecture

Backend .NET services call `services.AddFbmcpAuth(config, configure?)` (`AuthServiceCollectionExtensions.cs`), which registers:

- `AuthOptions` bound to the `Auth` configuration section with startup validation requiring `ServiceUrl`, `ServiceSecret`, and `Audience`.
- `IMemoryCache` and `IHttpContextAccessor`.
- Typed `HttpClient` for `AuthApiClient` (`BaseAddress = ServiceUrl`, `Timeout = AuthOptions.Timeout`, default 5 s).
- `IAuthTokenService` implemented by `AuthTokenService`.
- Authentication scheme `"FbmcpAuth"` (`FbmcpAuthHandler`) as `DefaultAuthenticateScheme`, and `AuthOptions.ChallengeScheme ?? "FbmcpAuth"` as `DefaultChallengeScheme`.
- Authorization policies (`AuthPolicies`):
  - `viewer`: requires `viewer`, `operator`, or `admin`.
  - `operator`: requires `operator` or `admin`.
  - `admin`: requires `admin`.

Outbound service-to-service HTTP clients call `.AddFbmcpAuthTokenHandler(audience)` to attach `FbmcpAuthTokenHandler`, a `DelegatingHandler` that extracts the incoming request's `Authorization: Bearer` token from `IHttpContextAccessor`, exchanges it for `audience` via `AuthApiClient.ExchangeAsync`, and attaches the exchanged bearer token to the outbound request.

## Error Handling and Secret Hygiene

- `AuthBackendException`, `KeycloakAdminException`, and `AuthServiceException` messages include HTTP status codes, endpoint paths, or OAuth error codes, never raw tokens or secrets.
- `TokenExchanger.Detail` parses only `error` and `error_description` from JSON error bodies and discards non-JSON bodies.
- `InternalSecretFilter` compares UTF-8 bytes of `Auth:ServiceSecret` and `X-Fbmcp-Auth-Secret` in constant time via `CryptographicOperations.FixedTimeEquals`.
- Both `KeycloakTokenValidator` and `AuthApiClient.IntrospectAsync` reject tokens longer than 16 KB (`16 * 1024` characters).
