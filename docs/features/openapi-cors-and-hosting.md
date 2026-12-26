# OpenAPI, CORS, and Hosting

This document covers `Fbmcp.Auth`'s OpenAPI document generation, CORS configuration for portal origins, health probe, Kestrel and Windows Service hosting, and startup configuration validation (`src/Fbmcp.Auth/Program.cs`).

## OpenAPI Document

`OpenApiSetup.Add` registers a single OpenAPI document named `"v1"` via `Microsoft.AspNetCore.OpenApi`:

- **Endpoint**: `GET /openapi/v1.json`, protected by `.RequireAuthorization()`.
- **Metadata**:
  - `Title`: `"fbmcp-a auth API"`
  - `Version`: `"1.0.0"`
  - `Description`: `"The signed-in user's roles, the portal's users, and the roles an admin gives them."`
- **Path filtering**: The document transformer removes every path that does not start with `/v1/`. This keeps `/health` and `/internal/v1/*` out of the published schema so `daph` generates its TypeScript client strictly from the portal API.
- **Checked-in snapshot**: `docs/api/auth.openapi.json` holds the normalized JSON snapshot (also bundled into release archives by `.github/workflows/ci.yml`).
- **Drift enforcement**: `ApiTests.Openapi_document_is_current` fetches `/openapi/v1.json` from the test host and asserts byte-for-byte equality after JSON normalization. To regenerate the snapshot after changing `/v1/*` routes or DTOs:
  ```bash
  FBMCPA_UPDATE_OPENAPI=1 dotnet test fbmcp-a.slnx
  ```

## Portal CORS

Browser requests from portal frontends (such as `daph`) are authorized by the `"portal"` CORS policy:

- **Scope**: Applied only to the `/v1` route group (`RequireCors("portal")`). `/internal/v1/*` and `/health` do not enable CORS.
- **Configuration**: Reads `Cors:Origins` (`string[]`). Each element may contain one or more comma-separated origins (allowing a single setting such as `PORTAL_URLS` to pass multiple origins). Entries are split on `,`, trimmed of whitespace and trailing `/`, and deduplicated case-insensitively (`StringComparer.OrdinalIgnoreCase`).
- **Permissions**: Configured with `WithOrigins(origins).AllowAnyHeader().AllowAnyMethod()`. Unlisted origins receive no `Access-Control-Allow-Origin` header.

## Health Endpoint

- **Route**: `GET /health`
- **Authentication**: Anonymous (no authorization required).
- **Response (`200 OK`)**:

```json
{
  "status": "ok"
}
```

## Hosting, Kestrel Limits, and Middleware

- **Request size limit**: Kestrel caps `Limits.MaxRequestBodySize` at `256 * 1024` bytes (256 KB).
- **Local configuration file**: Loads optional `appsettings.Local.json` with `reloadOnChange: true` alongside standard `appsettings.json` and environment variables.
- **Windows Service hosting**: Calls `builder.Host.UseWindowsService(o => o.ServiceName = "fbmcp-a")` so the binary can run directly as a Windows Service (`Microsoft.Extensions.Hosting.WindowsServices`).
- **Globalization**: `Fbmcp.Auth.csproj` sets `InvariantGlobalization=true`.
- **Error formatting**: Registers `AddProblemDetails()` and places `UseExceptionHandler()` and `UseStatusCodePages()` at the start of the HTTP pipeline, followed by `UseCors()`, `UseAuthentication()`, and `UseAuthorization()`.

## Startup Configuration Validation

At startup, `Program.cs` enforces:

1. `Auth:ServiceSecret` must be non-empty (`ValidateOnStart()`).
2. `Keycloak:Authority` must be non-empty unless `ASPNETCORE_ENVIRONMENT` is `"Testing"`.

### Default `appsettings.json` Values

| Key | Default |
| --- | --- |
| `AllowedHosts` | `"*"` |
| `Keycloak:Authority` | `""` |
| `Keycloak:Realm` | `"fbmcp"` |
| `Keycloak:ClientId` | `"fbmcp-a"` |
| `Keycloak:ClientSecret` | `""` |
| `Keycloak:RequireHttpsMetadata` | `true` |
| `Keycloak:Audiences` | `["fbmcp-c", "fbmcp-assist", "fbmcp-a", "fbmcp-mcp", "fbmcp-admin"]` |
| `Keycloak:RolesClient` | `"fbmcp-a"` |
| `Auth:ServiceSecret` | `""` |
| `Cors:Origins` | `[]` |

## Tests

Covered in `tests/Fbmcp.Auth.Tests/ApiTests.cs` (`The_portal_origin_may_call_the_api`, `Another_origin_gets_no_cors_headers`, `Anonymous_calls_are_refused`, `A_token_for_another_realm_is_not_a_fbmcp_token`, `Openapi_document_is_current`).
