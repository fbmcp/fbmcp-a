# System Architecture (`fbmcp-suite` Integration)

`fbmcp-a` is the central authentication and authorization boundary for the entire `fbmcp-suite`. It isolates Keycloak from every application service so that only `fbmcp-a` holds Keycloak client credentials, reads OIDC signing keys, exchanges tokens, and calls the Keycloak Admin API.

## Deployment Topology

In `fbmcp-docker`, `fbmcp-a` runs in the dedicated auth stack (`docker-compose.auth.yml`), separate from the application stack (`docker-compose.yml`):

```
[Browser / daph]
      │
      ├── OIDC login ──────────────────► [Keycloak 26.4 (realms/fbmcp)] ◄──► [keycloak-postgres] (kcdata, internal)
      │                                         ▲
      ├── /v1/* (Bearer JWT, CORS) ────► [fbmcp-a :5120] (auth network)
      │                                         ▲
      └── API calls (Bearer JWT) ──────► [Application Stack Services]
                                          (fbmcp-c, fbmcp-crud-*, fbmcp-assist,
                                           fbmcp-query, fbmcp-admin, fbmcp-houses-mcp)
                                                │
                                                └── /internal/v1/* (X-Fbmcp-Auth-Secret) ──► [fbmcp-a :5120]
```

### Auth Stack (`docker-compose.auth.yml`)

- `kcdata` network (`internal: true`): Connects `keycloak-postgres` and `keycloak`.
- `auth` network: Connects `keycloak` (port `8080`), `keycloak-sync` (realm and theme provisioning), and `fbmcp-a` (port `5120`).
- Inside Docker, `fbmcp-a` uses `Keycloak:Authority` for the public issuer URL that appears in token `iss` claims, and overrides `Keycloak:MetadataAddress`, `Keycloak:TokenEndpoint`, and `Keycloak:AdminUrl` to reach Keycloak directly over the internal `auth` network.

## Suite Consumers of `fbmcp-a`

### Frontend Portal (`daph`)

- Users sign in via Keycloak (`realms/fbmcp`, client `fbmcp-portal`), receiving an access token whose audience is `fbmcp-c` and whose client roles live under `resource_access["fbmcp-a"].roles`.
- `daph` calls `fbmcp-a` directly from the browser (`AUTH_URL`) on `/v1/*` endpoints:
  - `GET /v1/me` — resolves the signed-in user's identity, roles, and workspace scope.
  - `GET /v1/users` — searches realm users for share dialogs.
  - `GET /v1/users/{userId}/roles` and `PUT /v1/users/{userId}/roles` — reads and updates user roles (admin only).
  - `GET /v1/clients/service-accounts` — lists `client_credentials` service accounts and their roles (admin only).
- `daph` generates its TypeScript API client from `fbmcp-a`'s OpenAPI document (`docs/api/auth.openapi.json`, served at `/openapi/v1.json`), which exposes only `/v1/*` paths.
- `Cors:Origins` (configured via comma-separated origins such as `PORTAL_URLS`) authorizes browser requests from `daph` to `/v1/*`. `/internal/v1/*` never emits CORS headers.

### Backend Services Using `Fbmcp.Auth.Client`

Every authenticated .NET backend service references `Fbmcp.Auth.Client` and configures `Auth:ServiceUrl`, `Auth:ServiceSecret` (`Auth__ServiceSecret`), and its own `Auth:Audience`:

| Service | Port | `Auth:Audience` | Uses `fbmcp-a` For |
| --- | --- | --- | --- |
| `fbmcp-c` (`Fbmcp.Api`) | `5080` | `fbmcp-c` | Token introspection (`POST /internal/v1/introspect`), user name lookup (`POST /internal/v1/users`). |
| `fbmcp-crud-real-estate` | `5130` | `fbmcp-crud` | Token introspection for calls from `daph` and `fbmcp-houses-mcp`. |
| `fbmcp-crud-monitoring` | `5130` (host `5131`) | `fbmcp-crud` | Token introspection for calls from `daph` and `fbmcp-c`. |
| `fbmcp-assist` | `5100` | `fbmcp-assist` | Token introspection for chat requests from `daph`; token exchange (`POST /internal/v1/exchange`) to call `fbmcp-query` (`fbmcp-mcp`), `fbmcp-houses-mcp` (`fbmcp-mcp`), and `fbmcp-c` (`fbmcp-c`). |
| `fbmcp-query` | `5090` | `fbmcp-mcp` | Token introspection (with custom `ChallengeScheme` for RFC 9728 MCP metadata); token exchange to call `fbmcp-c` (`fbmcp-c`). |
| `fbmcp-admin` | `5110` | `fbmcp-admin` | Token introspection (with custom `ChallengeScheme`); token exchange to call `fbmcp-c` (`fbmcp-c`) and `fbmcp-assist` (`fbmcp-assist`). |
| `fbmcp-houses-mcp` | `5140` | `fbmcp-mcp` | Token introspection (with custom `ChallengeScheme`); token exchange to call `fbmcp-crud-real-estate` (`fbmcp-crud`). |

Services that do not authenticate through `fbmcp-a`:
- `fbmcp-w` authenticates ingest posts to `fbmcp-c` using `FBMCP_API_TOKEN` over loopback (`network_mode: "service:fbmcp-c"`).
- `fbmcp-ml` runs strictly on the internal `app` network and is called only by `fbmcp-c` using `FBMCP_ML_API_TOKEN` / `Ml__Secret`.

## Token Exchange Chains

Modules never forward a caller's token directly to another service with a different audience. Instead, they call `fbmcp-a`'s `POST /internal/v1/exchange` (via `FbmcpAuthTokenHandler` or `IAuthTokenService`):

1. **AI Assistant to Query MCP to Control Plane**:
   - `daph` sends a token for `fbmcp-assist` to `fbmcp-assist`.
   - `fbmcp-assist` exchanges it via `fbmcp-a` for audience `fbmcp-mcp` and calls `fbmcp-query`.
   - `fbmcp-query` introspects the `fbmcp-mcp` token via `fbmcp-a`, then exchanges it via `fbmcp-a` for audience `fbmcp-c` and calls `fbmcp-c`.
   - `fbmcp-c` introspects the `fbmcp-c` token via `fbmcp-a`.
2. **Real Estate MCP to Real Estate CRUD**:
   - Caller sends a token for `fbmcp-mcp` to `fbmcp-houses-mcp`.
   - `fbmcp-houses-mcp` exchanges it via `fbmcp-a` for audience `fbmcp-crud` and calls `fbmcp-crud-real-estate`.
   - `fbmcp-crud-real-estate` introspects the `fbmcp-crud` token via `fbmcp-a`.

On every exchange where the target `audience` differs from `Keycloak:RolesClient` (`fbmcp-a`), `TokenExchanger` requests both `audience=<target>` and `audience=fbmcp-a` from Keycloak so the resulting JWT keeps the user's `resource_access["fbmcp-a"].roles` claims.

## Shared Secret and Audiences

- **`Auth:ServiceSecret` (`Auth__ServiceSecret` / `FBMCP_AUTH_SERVICE_SECRET`)**: Shared secret sent in the `X-Fbmcp-Auth-Secret` header by every `Fbmcp.Auth.Client` consumer on `/internal/v1/*` requests. Verified in constant time by `InternalSecretFilter`.
- **`Keycloak:Audiences`**: Default configured list in `appsettings.json` is `["fbmcp-c", "fbmcp-assist", "fbmcp-a", "fbmcp-mcp", "fbmcp-admin"]`, controlling which tokens `fbmcp-a` accepts on its own `/v1/*` and `/openapi/v1.json` routes.
- **`Keycloak:RolesClient`**: Default is `fbmcp-a`. All suite roles (`viewer`, `operator`, `admin`) are client roles defined on this Keycloak client.
- **Workspace Scoping**: Service account or user tokens carrying the `fbmcp_workspaces` claim are parsed during introspection and propagated as `fbmcp_workspace` claims on the downstream `ClaimsPrincipal` so services can restrict access via `AuthUser.AllowsWorkspace(...)`.
