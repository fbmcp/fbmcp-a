# fbmcp-a

`fbmcp-a` is the authentication and authorization service for the `fbmcp-suite`, paired with the shared .NET client library `Fbmcp.Auth.Client`. It sits between Keycloak (`realms/fbmcp`) and every other service in the suite, handling JWT verification, RFC 8693 token exchange, and user/role queries without keeping a database of its own. The repository also holds the portal's gateway, `Fbmcp.Gateway`, which keeps the users' sessions.

For complete documentation, see [index.md](./index.md).

## What This Repository Contains

- `src/Fbmcp.Auth`: ASP.NET Core HTTP service (`net10.0`, default port `5120`) exposing `/v1/*` portal endpoints, `/internal/v1/*` service-to-service endpoints, `/health`, and `/openapi/v1.json`.
- `src/Fbmcp.Gateway`: The portal's only way to the services (port `5170`): sign-in, sessions, signed requests and limits.
- `src/Fbmcp.Accounts`: Sign-up, emails about accounts, recovery of a lost second step, the copy of a user's data, and the deletion of an account (port `5180`), for installations that want them.
- `src/Fbmcp.Auth.Identity`: Shared .NET class library with which services know each other by certificate.
- `src/Fbmcp.Auth.Client`: Shared .NET class library (`net10.0`) referenced by backend services to authenticate incoming bearer tokens through `fbmcp-a`, exchange tokens for downstream audiences, and resolve user names.
- `src/Fbmcp.Auth.Database`: Shared .NET class library that gives services separate PostgreSQL accounts and row rules, so that the database keeps users' rows apart, and encrypts personal details.
- `src/Fbmcp.Auth.Keys`: Shared .NET class library that reads and makes keys in the key service.
- `shared/StartupIntegrity.cs`: Startup Ed25519 manifest and IL hash verification compiled into `Fbmcp.Auth`, `Fbmcp.Gateway` and `Fbmcp.Accounts`.
- `scripts/`: Release hardening (`harden.mjs`) and distribution verification (`verify-dist.mjs`) scripts.
- `tests/Fbmcp.Auth.Tests`: xUnit integration and unit tests covering API endpoints, role hierarchy, token exchange, certificates, and OpenAPI parity.
- `tests/Fbmcp.Gateway.Tests`, `tests/Fbmcp.Accounts.Tests`: xUnit tests of the two services with a database, against PostgreSQL.

## Prerequisites

- .NET SDK `10.0.100` or later feature band (pinned in `global.json`).
- Node.js (only needed when running `scripts/harden.mjs` or `scripts/verify-dist.mjs`).
- A reachable Keycloak realm (`Keycloak:Authority`) and a folder with the service's certificate (`Service:Certificates`) when running a service outside tests.

## Build, Test, and Run

Build the solution:

```bash
dotnet build fbmcp-a.slnx
```

Run the test suite. It needs no Keycloak, but Docker for the key service, and a PostgreSQL:

```bash
eval "$(../fbmcp-docker/fbmcp-docker/scripts/test-key-service.sh start)"
export FBMCP_GATEWAY_TEST_POSTGRES="Host=localhost;Username=postgres;Password=postgres"
dotnet test fbmcp-a.slnx -c Release
```

Update the checked-in OpenAPI snapshot (`docs/api/auth.openapi.json`) when `/v1/*` endpoints change:

```bash
FBMCPA_UPDATE_OPENAPI=1 dotnet test fbmcp-a.slnx
```

To run both services with everything around them, use `scripts/local.sh up` in `fbmcp-docker`.

## Format and Lint

```bash
scripts/lint.sh                        # check every source file (needs uv)
scripts/lint.sh --fix                  # fix what the tools can fix
git config core.hooksPath .githooks    # once per clone: run the check before every commit
```

## Documentation

All architecture and feature guides are listed in [index.md](./index.md).
