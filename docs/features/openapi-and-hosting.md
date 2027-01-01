# OpenAPI and Hosting

This document covers `Fbmcp.Auth`'s OpenAPI document generation, callers, health probe, Kestrel hosting, and startup configuration validation (`src/Fbmcp.Auth/Program.cs`).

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

## Callers

| Path | Who may call it |
| --- | --- |
| `/v1/*` | `fbmcp-gateway`, `fbmcp-query`, `fbmcp-admin` |
| `/openapi/v1.json` | `fbmcp-gateway` |
| `/internal/v1/*` | Every service with rights in `CallerRights.cs` |
| `/health` | The container itself |

A browser reaches `/v1/*` only through the gateway. No path answers another website.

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
- **Globalization**: `Fbmcp.Auth.csproj` sets `InvariantGlobalization=true`.
- **Error formatting**: Registers `AddProblemDetails()` and places `UseServiceCallers`, `UseExceptionHandler()` and `UseStatusCodePages()` at the start of the HTTP pipeline, followed by `UseAuthentication()`, and `UseAuthorization()`.

## Startup Configuration Validation

At startup, `Program.cs` enforces:

1. `Service:Certificates`, `Service:Port` and `Service:LocalPort` must be set ([service-identity.md](./service-identity.md)).
2. `Keycloak:Authority` must be non-empty unless `ASPNETCORE_ENVIRONMENT` is `"Testing"`.

### Default `appsettings.json` Values

| Key | Default |
| --- | --- |
| `AllowedHosts` | `"*"` |
| `Keycloak:Authority` | `""` |
| `Keycloak:Realm` | `"fbmcp"` |
| `Keycloak:ClientId` | `"fbmcp-a"` |
| `Keycloak:RolesClient` | `"fbmcp-a"` |
| `Service:Port`, `Service:LocalPort` | `5120`, `5121` |

## Tests

Covered in `tests/Fbmcp.Auth.Tests/ApiTests.cs` (`Anonymous_calls_are_refused`, `A_token_for_another_realm_is_not_a_fbmcp_token`, `Openapi_document_is_current`).
