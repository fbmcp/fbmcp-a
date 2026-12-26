# Architecture

fbmcp-a is one small ASP.NET Core host (.NET 10) in front of Keycloak. It holds no data: Keycloak is the store of
users and roles, and fbmcp-a is the only service that reads it beyond the sign-in page.

For the system around it see [system.md](system.md).

## Context

```mermaid
flowchart LR
  daph["daph (browser)"]
  ai["fbmcp-c, fbmcp-query,<br/>fbmcp-admin, fbmcp-assist"]
  kc["Keycloak"]
  subgraph a["fbmcp-a"]
    v1["/v1/me, /v1/users,<br/>/v1/users/{id}/roles"]
    internal["/internal/v1/introspect,<br/>/internal/v1/exchange,<br/>/internal/v1/users"]
  end

  daph -- "sign-in (OIDC + PKCE)" --> kc
  daph -- "token: /v1" --> v1
  ai -- "token: /internal/v1<br/>(shared secret)" --> internal
  v1 -. "JWT validation (JWKS)" .-> kc
  internal -. "JWT validation (JWKS)" .-> kc
  v1 --> kc
  internal -. "token exchange, users<br/>(service account)" .-> kc
```

- **daph** signs in at Keycloak itself (the browser needs the login page), then asks fbmcp-a for the roles that
  hide what would be refused.
- **fbmcp-c and the fbmcp-ai services** send each caller's token to fbmcp-a. fbmcp-a answers with the user and the
  roles, and the module still decides which role each of its own endpoints needs.
- **The MCP servers** keep naming Keycloak's address in their protected resource metadata: that address is for the
  MCP client's user, not for the service.

## Projects

| Project | Holds |
|---|---|
| `src/Fbmcp.Auth` | The service: token checks, token exchange, users and roles. |
| `src/Fbmcp.Auth.Client` | What the other modules compile in: the `Auth` scheme, the policies, the token helpers and the cache. |
| `tests/Fbmcp.Auth.Tests` | Unit tests for the role rules, and the API against an in-memory Keycloak. |

## Endpoints

### The portal (`/v1`, a portal token)

| Call | Who | What |
|---|---|---|
| `GET /v1/me` | any signed-in user | The user's id, name and fbmcp roles. |
| `GET /v1/users?q=&max=` | any signed-in user | The realm's users whose name contains `q`, at most `max` (20). |
| `GET /v1/users/{id}/roles` | admin | A user's fbmcp roles. 404: no such user. |
| `PUT /v1/users/{id}/roles` | admin | Replaces a user's roles: any of `viewer`, `operator`, `admin`. |

daph calls these from the portal's origin, so `Cors:Origins` lists that origin; no other origin may call `/v1`.

### The modules (`/internal/v1`, the shared secret)

| Call | What |
|---|---|
| `POST /internal/v1/introspect` | `{token, audience}`: `{active, userId, userName, roles}`. |
| `POST /internal/v1/exchange` | `{subjectToken, audience}`: `{accessToken, expiresIn}`, through Keycloak. |
| `POST /internal/v1/users` | `{ids}`: the names of the users that exist. |

The internal calls carry `X-Fbmcp-Auth-Secret` (`Auth:ServiceSecret`). The proxy never forwards `/internal`, so they
stay inside the installation's network.

## Roles

- The roles are client roles of the `fbmcp-a` client in the `fbmcp` realm: `viewer`, `operator`, `admin`.
- `operator` includes `viewer`, and `admin` includes both.
- A token's roles are read from `resource_access.fbmcp-a.roles`.
- An exchanged token carries only the roles of the audiences it was asked for. So fbmcp-a always asks for its own client
  as well, and every service in a chain (fbmcp-assist, fbmcp-query, fbmcp-c) sees the user's roles. In Keycloak the client
  `fbmcp-a` needs an audience mapper for each audience, itself included (fbmcp-docker's `keycloak/sync-realm.sh`).
- daph's token carries `fbmcp-c` as its audience, so fbmcp-a accepts any of the realm's services as an audience
  (`Keycloak:Audiences`).

## Token checks

A token is checked against the realm's signing keys, its issuer, its lifetime and the audience the calling module
names. Keycloak's keys come from the realm's OIDC metadata and are refreshed by `ConfigurationManager`.

The module's answer is cached in the module, keyed by the audience and a SHA-256 of the token, for
`Auth:CacheTtl` (60 seconds). The module asks fbmcp-a once a minute per user at most. If fbmcp-a cannot be reached, a
token it checked earlier keeps working for as long as the module remembers it; a token it never saw is refused.

## The Keycloak client

`fbmcp-a` is one confidential Keycloak client:

- a client secret for the standard token exchange (RFC 8693) and for the service account;
- a service account with `view-users` and `manage-users` of the realm, which is what `/v1/users` and the roles
  endpoints need.

daph, the MCP clients and the other services never get that secret.

## Settings

`src/Fbmcp.Auth/appsettings.json`; `appsettings.Local.json` next to it overrides them.

| Section | Meaning |
|---|---|
| `Keycloak:Authority` | The realm URL as it appears in tokens (`iss`), for example `https://keycloak.example/realms/fbmcp`. |
| `Keycloak:MetadataAddress` | Where to read the OIDC metadata when it differs (inside Docker). |
| `Keycloak:AdminUrl` | Keycloak's admin API for the realm, when it differs from `Authority`. |
| `Keycloak:Realm` | The realm name for the admin API when `AdminUrl` is empty (`fbmcp`). |
| `Keycloak:ClientId`, `ClientSecret` | fbmcp-a's own client and its secret. |
| `Keycloak:Audiences` | The audiences a portal token may carry (daph's is `fbmcp-c`). |
| `Keycloak:RolesClient` | The client whose roles are the fbmcp roles. |
| `Keycloak:RequireHttpsMetadata` | False only inside Docker, where Keycloak is plain HTTP behind the proxy. |
| `Auth:ServiceSecret` | The secret the modules send on `/internal/v1` (`FBMCP_AUTH_SERVICE_SECRET`). |
| `Cors:Origins` | The origins allowed to call `/v1` from a browser: the portal's URL (`DAPH_URL`) and every other portal that shares this deployment (`PORTAL_URLS`). One entry may hold several origins separated by commas. |
