# fbmcp-a

fbmcp-a is the Keycloak integration of the fbmcp system. It is the only service that reads Keycloak beyond the
sign-in page: it checks the tokens the portal and the other services receive, exchanges a caller's token for one of
another service, and reads the realm's users and their roles.

ASP.NET Core on .NET 10. It keeps no database: Keycloak is the store of users and roles.

**In the system:** daph asks it who is signed in and which users exist; fbmcp-c and the fbmcp-ai services send it
every token before they answer a request. It runs in the auth deployment next to Keycloak, separately from the
application containers, which reach it through its public URL (`FBMCP_AUTH_URL`). The rest of the system is in
[daph's docs/system.md](../daph/docs/system.md).

## Build, test, run

```sh
dotnet build src/Fbmcp.Auth
dotnet test fbmcp-a.slnx
dotnet run --project src/Fbmcp.Auth
```

- `FBMCPA_UPDATE_OPENAPI=1 dotnet test` rewrites `docs/api/auth.openapi.json` after an intended API change (daph
  generates its client from it).
- Settings are in `src/Fbmcp.Auth/appsettings.json`; put local ones in `appsettings.Local.json` (not committed).
- The host needs a Keycloak realm and a confidential client with a service account (docs/architecture.md).

## API

| Document | For |
|---|---|
| `/openapi/v1.json` ([docs/api/auth.openapi.json](docs/api/auth.openapi.json)) | daph (roles, users, their roles) |
| `/v1/me`, `/v1/users`, `/v1/users/{id}/roles` | daph |
| `/internal/v1/introspect`, `/internal/v1/exchange`, `/internal/v1/users` | fbmcp-c and the fbmcp-ai services, with the shared secret |

## The client library

`src/Fbmcp.Auth.Client` is what the other modules compile in. `AddFbmcpAuth` registers the `Auth` scheme, the
`viewer`/`operator`/`admin` policies and the token helpers; `AddFbmcpAuthTokenHandler` puts an exchanged token on a
typed HTTP client. A checked token is remembered for `Auth:CacheTtl` (60 seconds), so fbmcp-a is asked about a token
once a minute at most.

## Documentation

- [docs/architecture.md](docs/architecture.md): projects, endpoints, the Keycloak calls and the cache.
- [docs/system.md](docs/system.md): where fbmcp-a fits in the fbmcp system.
