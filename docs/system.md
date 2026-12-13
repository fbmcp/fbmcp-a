# The fbmcp system, seen from fbmcp-a

fbmcp finds lines in log archives and shows what it found. The whole system, with every repository and every flow,
is described in daph's [system architecture](../../daph/docs/system.md). This page shows where fbmcp-a fits in it.

| Repository | Job |
|---|---|
| fbme, fbmp, fbmdr | Native libraries: extract, parse, report. |
| fbmcp-w | The agent. Runs workflows and talks to fbmcp-c. |
| fbmcp-c | The server: agents, ingest, rows and summaries, and the portal's API. |
| **fbmcp-a** | **This repository.** Keycloak: token checks, token exchange, users and roles. |
| fbmcp-crud | CRUD APIs per vertical, such as the real-estate houses behind daph's My houses. |
| daph | The portal. |
| fbmcp-ai | fbmcp-assist, fbmcp-query, fbmcp-admin and the local MCP servers. |
| fbmcp-l | License keys and issuing. |
| fbmcp-docker | Runs everything, Keycloak included. |

## How fbmcp-a connects

```mermaid
flowchart LR
  daph["daph"]
  c["fbmcp-c"]
  q["fbmcp-query"]
  ad["fbmcp-admin"]
  as["fbmcp-assist"]
  kc["Keycloak"]
  cr["fbmcp-crud"]
  a["fbmcp-a"]

  daph -- "sign-in (OIDC + PKCE)" --> kc
  daph -- "/v1/me, /v1/users<br/>(user token)" --> a
  daph -- "/api/v1 (user token)" --> c
  c -- "/internal/v1<br/>(shared secret)" --> a
  q -- "/internal/v1" --> a
  ad -- "/internal/v1" --> a
  as -- "/internal/v1" --> a
  daph -- "/api/v1 (user token)" --> cr
  cr -- "/internal/v1" --> a
  q -- "/api/v1 (exchanged token)" --> c
  ad -- "/api/v1, /v1/settings<br/>(exchanged token)" --> c
  as -- "/api/v1/tiles/check<br/>(exchanged token)" --> c
  a -. "JWKS, token exchange,<br/>users and roles" .-> kc
```

- **Sign-in.** Keycloak signs people in. daph is a public client; the MCP clients are public clients too. Their
  tokens name the service they are for as the audience.
- **Token checks.** No module validates a token itself. Each sends it to fbmcp-a, which answers with the user and
  the roles it proves; the module then applies its own role rules.
- **Token exchange.** A service that must call another one asks fbmcp-a for a token of the same user for that
  audience. The caller's token is never sent on.
- **Users and roles.** fbmcp-a reads the realm's users with its service account, for daph's share dialog, and an
  admin can give and take roles through `/v1/users/{id}/roles`.
- **No data.** fbmcp-a keeps nothing but a short cache of tokens it checked. Keycloak owns users and roles.
