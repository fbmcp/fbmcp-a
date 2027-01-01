# Internal Architecture

`fbmcp-a` is a .NET 10 (`net10.0`) solution with three services and four shared libraries:

1. `src/Fbmcp.Auth` — ASP.NET Core Minimal API service that wraps Keycloak OIDC metadata, token exchange, and the Keycloak Admin API.
2. `src/Fbmcp.Gateway` — The portal's only way to the services: sign-in, sessions, signed requests and limits ([features/gateway.md](./features/gateway.md)).
3. `src/Fbmcp.Accounts` — Sign-up, emails about accounts, and recovery of a lost second step ([features/accounts.md](./features/accounts.md)). It also leads the copy of a user's data and the deletion of an account ([features/own-data-and-deletion.md](./features/own-data-and-deletion.md)).
4. `src/Fbmcp.Auth.Client` — Shared library that backend services reference to authenticate incoming requests through `fbmcp-a`, exchange tokens for downstream services, and look up user names.
5. `src/Fbmcp.Auth.Identity` — Shared library with which services know each other by certificate ([features/service-identity.md](./features/service-identity.md)).
6. `src/Fbmcp.Auth.Database` — Shared library for services with a database: separate accounts, the setup step, row rules ([features/database-row-rules.md](./features/database-row-rules.md)), and encrypted texts ([features/encrypted-texts.md](./features/encrypted-texts.md)).
7. `src/Fbmcp.Auth.Keys` — The client of the key service.

`Fbmcp.Auth` has no database or persistent state: its state lives in Keycloak. `Fbmcp.Gateway` keeps the sessions in PostgreSQL. `Fbmcp.Accounts` keeps waiting emails and recoveries there. All three are separate programs: the gateway faces the browser and cannot manage users, and the accounts service faces the mail provider and gets only the few changes that `Fbmcp.Auth` allows it.

## Solution and Build Configuration

- `Directory.Build.props` sets `TargetFramework` to `net10.0`, `Nullable=enable`, `ImplicitUsings=enable`, `TreatWarningsAsErrors=true`, `AnalysisLevel=latest-recommended`, `Deterministic=true`, `Version=4.1.0`, and `AspNetPatch=10.0.15`.
- `global.json` pins the SDK to `10.0.100` (`rollForward: latestFeature`).
- `Fbmcp.Auth.csproj` sets `InvariantGlobalization=true`, links `../../shared/StartupIntegrity.cs`, references `Fbmcp.Auth.Client`, and explicitly pins `Microsoft.Bcl.Cryptography` `10.0.16` alongside `Microsoft.AspNetCore.Authentication.JwtBearer` and `Microsoft.AspNetCore.OpenApi` (`10.0.15`).
- `Fbmcp.Auth.Client.csproj` uses `Microsoft.AspNetCore.App` framework reference and exposes internals via `InternalsVisibleTo` to `Fbmcp.Auth.Tests`, `Fbmcp.Api.IntegrationTests`, `Fbmcp.Api.Tests`, `Fbmcp.Query.Tests`, `Fbmcp.Admin.Tests`, and `Fbmcp.Assist.Tests`.

## `Fbmcp.Auth` Service Architecture

### Startup Sequence (`Program.cs`)

1. `Fbmcp.Integrity.StartupIntegrity.VerifyOnStartup("fbmcp-a")` runs before the web host builder is created.
2. `WebApplication.CreateBuilder(args)` loads configuration and adds optional `appsettings.Local.json` (`reloadOnChange: true`).
3. Kestrel caps `MaxRequestBodySize` at `256 * 1024` bytes (256 KB).
4. Startup validation checks:
   - The certificate and the ports of `Service` must be set (`AddServiceIdentity`).
   - `Keycloak:Authority` must be non-empty unless the environment is `Testing`.
5. Middleware pipeline order:
   - `UseServiceCallers()` refuses every service that is not on the list of the path, before anything else runs.
   - `UseExceptionHandler()` + `UseStatusCodePages()` (paired with `AddProblemDetails()`).
   - `UseAuthentication()` (`UserTokenHandler`).
   - `UseAuthorization()` (one policy per permission; `Endpoints.Calls` says which `/v1` route asks for which).
6. Routes mapped:
   - `GET /health` — anonymous health probe returning `{ "status": "ok" }`.
   - `GET /openapi/v1.json` — OpenAPI document for `/v1/*` paths, requiring `data.read`.
   - `/v1/*` — portal API group (`RequirePermissions(Calls)`).
   - `/internal/v1/*` — service-to-service API group (rights per caller in `CallerRights.cs`).

### Core Components in `Fbmcp.Auth`

| Component | Responsibility |
| --- | --- |
| `KeycloakOptions` (`KeycloakOptions.cs`) | Binds `Keycloak` config section and resolves `TokenEndpoint`, `MetadataAddress`, and `AdminUrl` from `Authority` when overrides are not set. |
| `KeycloakRoles` (`KeycloakOptions.cs`) | Parses `resource_access.<RolesClient>.roles` JSON from JWT claims and filters to known `AuthRoles` (`member`, `viewer`, `operator`, `admin`). |
| `KeycloakTokenValidator` (`KeycloakTokenValidator.cs`) | Implements `ITokenValidator`. Fetches and refreshes OIDC signing keys via `ConfigurationManager<OpenIdConnectConfiguration>` (`keycloak-metadata` `HttpClient`), validates JWT issuer, audience, signature, and lifetime (`ClockSkew = 1 min`, max token length 16 KB), and maps claims to `AuthUser`. |
| `Rights` (`CallerRights.cs`) | Says for each service, by the name in its certificate, which audience it may ask about, for which audiences it may exchange, and whether it may look up names or end sessions. |
| `LiveTokens`, `KeycloakTokenState` (`LiveTokens.cs`) | Asks Keycloak at every check whether the token still counts, and which roles the user has now. |
| `UserTokenHandler` (`UserTokenHandler.cs`) | Signs a user in to the `/v1/*` calls with a token that is good for the service that sends it. |
| `TokenExchanger` (`TokenExchanger.cs`) | Implements `ITokenExchanger`. Performs RFC 8693 token exchange against Keycloak's token endpoint, requests both the target `audience` and `RolesClient` (when different), and caches results in `IMemoryCache` keyed by audience and SHA-256 hash of `subjectToken` for `expires_in - 30s`. |
| `KeycloakAdminClient` (`KeycloakAdminClient.cs`) | Implements `IKeycloakAdmin`. Uses a typed `HttpClient` (`BaseAddress = ResolvedAdminUrl()`, 15 s timeout) and client-credentials service token with the optional scope `kc-admin-api` (Keycloak refuses other tokens on its admin API) (`kc:service-token` cached for `expires_in - 30s`) to search users, fetch user names by ID, list service accounts, and read/replace `RolesClient` role mappings. |
| `Endpoints` (`Endpoints.cs`) | Maps all `/v1/*` and `/internal/v1/*` handlers, translates `KeycloakAdminException` and `AuthBackendException` into HTTP `404`, `400`, or `502` responses. |
| `OpenApiSetup` (`Program.cs`) | Configures document `"v1"`, sets title/version/description, and strips any path not starting with `/v1/`. |

### Authentication Paths Inside `Fbmcp.Auth`

`Fbmcp.Auth` enforces two distinct authentication mechanisms, on top of the certificate that every caller shows:

1. **Portal routes (`/v1/*`) and `/openapi/v1.json`**: `UserTokenHandler` takes the user's token. It must be good for the service that sent it (`Rights`), and Keycloak must still let it count (`LiveTokens`).
2. **Internal routes (`/internal/v1/*`)**: Need no user. The certificate of the calling service decides what it may ask.

### Caching Summary

Whether a token still counts is never cached.

| Cache Location | Key Shape | Lifetime | Purpose |
| --- | --- | --- | --- |
| `KeycloakTokenValidator` | `ConfigurationManager` internal | Default OIDC refresh policy | Avoids fetching Keycloak JWKS on every introspection call. |
| `TokenExchanger` (`Fbmcp.Auth`) | `tx:<audience>:<SHA256(subjectToken)>` | `expires_in - 30s` (when > 0) | Reuses exchanged tokens across repeated calls. |
| `KeycloakAdminClient` (`Fbmcp.Auth`) | `kc:service-token` | `expires_in - 30s` (when > 0) | Reuses `fbmcp-a`'s client-credentials token for Keycloak Admin API calls. |
| `KeycloakAdminClient._clientUuid` | Instance field | Instance lifetime (typed `HttpClient` is transient) | Caches the Keycloak internal UUID of `Keycloak:RolesClient`. |
| `AuthApiClient.ExchangeAsync` (`Fbmcp.Auth.Client`) | `tx:<audience>:<SHA256(subjectToken)>` | `expires_in - 30s` (when > 0) | Avoids calling `fbmcp-a` `/internal/v1/exchange` for already-exchanged tokens. |

## `Fbmcp.Auth.Client` Library Architecture

Backend .NET services call `services.AddFbmcpAuth(config, configure?)` (`AuthServiceCollectionExtensions.cs`), which registers:

- `AuthOptions` bound to the `Auth` configuration section with startup validation requiring `ServiceUrl` and `Audience`.
- `IMemoryCache` and `IHttpContextAccessor`.
- Typed `HttpClient` for `AuthApiClient` (`BaseAddress = ServiceUrl`, `Timeout = AuthOptions.Timeout`, default 5 s).
- `IAuthTokenService` implemented by `AuthTokenService`.
- Authentication scheme `"FbmcpAuth"` (`FbmcpAuthHandler`) as `DefaultAuthenticateScheme`, and `AuthOptions.ChallengeScheme ?? "FbmcpAuth"` as `DefaultChallengeScheme`.
- One policy per permission (`Permissions.All`), and `RequirePermissions` to ask for them on a route group.

Outbound service-to-service HTTP clients call `.AddFbmcpAuthTokenHandler(audience)` to attach `FbmcpAuthTokenHandler`, a `DelegatingHandler` that extracts the incoming request's `Authorization: Bearer` token from `IHttpContextAccessor`, exchanges it for `audience` via `AuthApiClient.ExchangeAsync`, and attaches the exchanged bearer token to the outbound request.

## Error Handling and Secret Hygiene

- `AuthBackendException`, `KeycloakAdminException`, and `AuthServiceException` messages include HTTP status codes, endpoint paths, or OAuth error codes, never raw tokens or secrets.
- `TokenExchanger.Detail` parses only `error` and `error_description` from JSON error bodies and discards non-JSON bodies.
- Both `KeycloakTokenValidator` and `AuthApiClient.IntrospectAsync` reject tokens longer than 16 KB (`16 * 1024` characters).
