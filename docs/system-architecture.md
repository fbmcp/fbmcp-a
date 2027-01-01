# System Architecture (`fbmcp-suite` Integration)

`fbmcp-a` is the central authentication and authorization boundary for the entire `fbmcp-suite`. It isolates Keycloak from every application service so that only `fbmcp-a` exchanges tokens, asks whether they still count, and calls the Keycloak Admin API. Only the gateway signs users in.

## Deployment Topology

In `fbmcp-docker`, `fbmcp-a` runs in the dedicated auth stack (`docker-compose.auth.yml`), separate from the application stack (`docker-compose.yml`):

```mermaid
flowchart LR
  B["Browser (daph)"] -->|"cookie + signed requests"| P["proxy"]
  P --> GW["fbmcp-gateway :5170"]
  P -->|"sign-in page"| KC["Keycloak (realms/fbmcp) :8443"]
  GW -->|"code, refresh token"| KC
  GW -->|"check, exchange, end sessions"| A["fbmcp-a :5120"]
  GW -->|"token for one service"| S["fbmcp-c, fbmcp-crud-*, fbmcp-messages, fbmcp-assist"]
  M["fbmcp-query, fbmcp-admin, fbmcp-houses-mcp"] --> A
  S --> A
  A --> KC
  GW -->|"sign-up, recoveries, deletions"| AC["fbmcp-accounts :5180"]
  AC -->|"make an account, reset a second step"| A
  KC -->|"emails"| AC
  AC --> BR["Brevo"]
  KC --- DB["keycloak-postgres"]
```

`fbmcp-gateway` runs in the application stack. Every arrow between services is TLS 1.3 with a certificate on both sides ([features/service-identity.md](./features/service-identity.md)).

### Auth Stack (`docker-compose.auth.yml`)

- `kcdata` network (`internal: true`): Connects `keycloak-postgres` and `keycloak`.
- `auth` network: Connects `keycloak` (port `8443`), `keycloak-sync` (realm and theme provisioning), and `fbmcp-a` (port `5120`).
- In the real-estate portal, `fbmcp-accounts` (port `5180`) is in both networks ([features/accounts.md](./features/accounts.md)).
- Inside Docker, `fbmcp-a` uses `Keycloak:Authority` for the public issuer URL that appears in token `iss` claims, and overrides `Keycloak:MetadataAddress`, `Keycloak:TokenEndpoint`, and `Keycloak:AdminUrl` to reach Keycloak directly over the internal `auth` network.

## Suite Consumers of `fbmcp-a`

### Frontend Portal (`daph`)

- Users sign in through the gateway (Keycloak client `fbmcp-gateway`). The browser gets no token.
- `daph` calls `/gateway/auth/v1/*`, which the gateway passes on to `/v1/*`:
  - `GET /v1/me` — resolves the signed-in user's identity, roles, and workspace scope.
  - `GET /v1/users` — searches realm users for share dialogs.
  - `GET /v1/users/{userId}/roles` and `PUT /v1/users/{userId}/roles` — reads and updates user roles (admin only).
  - `GET /v1/clients/service-accounts` — lists `client_credentials` service accounts and their roles (admin only).
- `daph` generates its TypeScript API client from `fbmcp-a`'s OpenAPI document (`docs/api/auth.openapi.json`, served at `/openapi/v1.json`), which exposes only `/v1/*` paths.

### Backend Services Using `Fbmcp.Auth.Client`

Every authenticated .NET backend service references `Fbmcp.Auth.Client` and configures `Auth:ServiceUrl` and its own `Auth:Audience`. Its certificate says who it is:

| Service | Port | `Auth:Audience` | Uses `fbmcp-a` For |
| --- | --- | --- | --- |
| `fbmcp-c` (`Fbmcp.Api`) | `5081` | `fbmcp-c` | Token introspection (`POST /internal/v1/introspect`), user name lookup (`POST /internal/v1/users`). |
| `fbmcp-gateway` | `5170` | `fbmcp-a` | Checks that a session still counts; token exchange for `fbmcp-c`, `fbmcp-crud` and `fbmcp-assist`; ending sessions. |
| `fbmcp-accounts` | `5180` | `fbmcp-a` | Token introspection for recoveries; finding, making and removing accounts, and resetting a second step (`/internal/v1/accounts/*`). |
| `fbmcp-messages` | `5160` | `fbmcp-crud` | Token introspection for calls from `daph`. |
| `fbmcp-crud-real-estate` | `5130` | `fbmcp-crud` | Token introspection for calls from `daph` and `fbmcp-houses-mcp`. |
| `fbmcp-crud-monitoring` | `5130` | `fbmcp-crud` | Token introspection for calls from `daph` and `fbmcp-c`. |
| `fbmcp-assist` | `5100` | `fbmcp-assist` | Token introspection for chat requests from `daph`; token exchange (`POST /internal/v1/exchange`) to call `fbmcp-query` (`fbmcp-mcp`), `fbmcp-houses-mcp` (`fbmcp-mcp`), and `fbmcp-c` (`fbmcp-c`). |
| `fbmcp-query` | `5090` | `fbmcp-mcp` | Token introspection (with custom `ChallengeScheme` for RFC 9728 MCP metadata); token exchange to call `fbmcp-c` (`fbmcp-c`). |
| `fbmcp-admin` | `5110` | `fbmcp-admin` | Token introspection (with custom `ChallengeScheme`); token exchange to call `fbmcp-c` (`fbmcp-c`) and `fbmcp-assist` (`fbmcp-assist`). |
| `fbmcp-houses-mcp` | `5140` | `fbmcp-mcp` | Token introspection (with custom `ChallengeScheme`); token exchange to call `fbmcp-crud-real-estate` (`fbmcp-crud`). |

Services that do not authenticate through `fbmcp-a`:
- `fbmcp-w` authenticates ingest posts to `fbmcp-c` using `FBMCP_API_TOKEN` over loopback (`network_mode: "service:fbmcp-c"`).
- `fbmcp-ml` runs strictly on the internal `app` network and is called only by `fbmcp-c`, whose certificate is checked in front of it.

## Token Exchange Chains

Modules never forward a caller's token directly to another service with a different audience. Instead, they call `fbmcp-a`'s `POST /internal/v1/exchange` (via `FbmcpAuthTokenHandler` or `IAuthTokenService`):

1. **AI Assistant to Query MCP to Control Plane**:
   - The gateway exchanges the user's token for audience `fbmcp-assist` and calls `fbmcp-assist`.
   - `fbmcp-assist` exchanges it via `fbmcp-a` for audience `fbmcp-mcp` and calls `fbmcp-query`.
   - `fbmcp-query` introspects the `fbmcp-mcp` token via `fbmcp-a`, then exchanges it via `fbmcp-a` for audience `fbmcp-c` and calls `fbmcp-c`.
   - `fbmcp-c` introspects the `fbmcp-c` token via `fbmcp-a`.
2. **Real Estate MCP to Real Estate CRUD**:
   - Caller sends a token for `fbmcp-mcp` to `fbmcp-houses-mcp`.
   - `fbmcp-houses-mcp` exchanges it via `fbmcp-a` for audience `fbmcp-crud` and calls `fbmcp-crud-real-estate`.
   - `fbmcp-crud-real-estate` introspects the `fbmcp-crud` token via `fbmcp-a`.

On every exchange where the target `audience` differs from `Keycloak:RolesClient` (`fbmcp-a`), `TokenExchanger` requests both `audience=<target>` and `audience=fbmcp-a` from Keycloak so the resulting JWT keeps the user's `resource_access["fbmcp-a"].roles` claims.

## Audiences

- **Rights per service**: `CallerRights.cs` lists for each service which audience it may ask about and for which it may exchange. The certificate of one service gives nothing that another one may have.
- **From outside**: A token that `fbmcp-a` exchanged is for services only. A service that gets it through the proxy refuses it and logs an error.
- **`Keycloak:RolesClient`**: Default is `fbmcp-a`. All suite roles (`member`, `viewer`, `operator`, `admin`) are client roles defined on this Keycloak client.
- **Workspace Scoping**: Service account or user tokens carrying the `fbmcp_workspaces` claim are parsed during introspection and propagated as `fbmcp_workspace` claims on the downstream `ClaimsPrincipal` so services can restrict access via `AuthUser.AllowsWorkspace(...)`.
