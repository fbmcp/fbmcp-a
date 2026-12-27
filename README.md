# fbmcp-a

`fbmcp-a` is the authentication and authorization service for the `fbmcp-suite`, paired with the shared .NET client library `Fbmcp.Auth.Client`. It sits between Keycloak (`realms/fbmcp`) and every other service in the suite, handling JWT verification, RFC 8693 token exchange, and user/role queries without keeping a database of its own.

For complete documentation, see [index.md](./index.md).

## What This Repository Contains

- `src/Fbmcp.Auth`: ASP.NET Core HTTP service (`net10.0`, default port `5120`) exposing `/v1/*` portal endpoints, `/internal/v1/*` service-to-service endpoints, `/health`, and `/openapi/v1.json`.
- `src/Fbmcp.Auth.Client`: Shared .NET class library (`net10.0`) referenced by backend services to authenticate incoming bearer tokens through `fbmcp-a`, exchange tokens for downstream audiences, and resolve user names.
- `shared/StartupIntegrity.cs`: Startup Ed25519 manifest and IL hash verification compiled into `Fbmcp.Auth`.
- `scripts/`: Release hardening (`harden.mjs`) and distribution verification (`verify-dist.mjs`) scripts.
- `tests/Fbmcp.Auth.Tests`: xUnit integration and unit tests covering API endpoints, role hierarchy, token exchange, and OpenAPI parity.

## Prerequisites

- .NET SDK `10.0.100` or later feature band (pinned in `global.json`).
- Node.js (only needed when running `scripts/harden.mjs` or `scripts/verify-dist.mjs`).
- A reachable Keycloak realm (`Keycloak:Authority`, `Keycloak:ClientSecret`) and shared secret (`Auth:ServiceSecret`) when running the service outside tests.

## Build, Test, and Run

Build the solution:

```bash
dotnet build fbmcp-a.slnx
```

Run the test suite (runs in-memory with test doubles, no Keycloak required):

```bash
dotnet test fbmcp-a.slnx -c Release
```

Update the checked-in OpenAPI snapshot (`docs/api/auth.openapi.json`) when `/v1/*` endpoints change:

```bash
FBMCPA_UPDATE_OPENAPI=1 dotnet test fbmcp-a.slnx
```

Run the HTTP service locally (example with environment variables):

```bash
Keycloak__Authority="https://keycloak.example/realms/fbmcp" \
Keycloak__ClientSecret="your-client-secret" \
Auth__ServiceSecret="your-shared-secret" \
dotnet run --project src/Fbmcp.Auth --urls http://127.0.0.1:5120
```

## Format and Lint

```bash
scripts/lint.sh                        # check every source file (needs uv)
scripts/lint.sh --fix                  # fix what the tools can fix
git config core.hooksPath .githooks    # once per clone: run the check before every commit
```

## Documentation

All architecture and feature guides are listed in [index.md](./index.md).
