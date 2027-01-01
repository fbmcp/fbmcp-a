# Documentation Index

Map of all documentation in `fbmcp-a`.

## Repository Overview and Rules

- [README.md](./README.md) — Starter overview of `fbmcp-a`, prerequisites, and build, test, and run commands.
- [AGENTS.md](./AGENTS.md) — Mandatory rules for agents modifying or documenting this repository, plus layout and verification commands.

## Architecture

- [docs/architecture.md](./docs/architecture.md) — Internal architecture of `Fbmcp.Auth`, `Fbmcp.Gateway`, `Fbmcp.Accounts`, the shared libraries, Keycloak integration, middleware, caching, and security controls.
- [docs/system-architecture.md](./docs/system-architecture.md) — How `fbmcp-a` fits into the `fbmcp-suite` deployment topology, network isolation, service consumers, audiences, and token exchange chains.

## Features

- [docs/features/token-introspection.md](./docs/features/token-introspection.md) — JWT signature, issuer, audience, and lifetime verification, the check that the session still counts, role extraction, service account naming, and workspace claim parsing.
- [docs/features/token-exchange.md](./docs/features/token-exchange.md) — RFC 8693 standard token exchange with dual-audience role preservation and in-memory token caching.
- [docs/features/user-and-role-management.md](./docs/features/user-and-role-management.md) — Portal `/v1` user, role, and service account endpoints, internal batch user lookup, ending sessions, Keycloak Admin API client, and the `viewer`/`operator`/`admin` role hierarchy.
- [docs/features/auth-client-sdk.md](./docs/features/auth-client-sdk.md) — `Fbmcp.Auth.Client` integration library: ASP.NET Core authentication handler, authorization policies, a check of every token at every request, and outbound token-exchange handler.
- [docs/features/encrypted-texts.md](./docs/features/encrypted-texts.md) — `Fbmcp.Auth.Keys` and `Fbmcp.Auth.Database/Sealing`: texts that the database holds only encrypted, with one key per owner.
- [docs/features/database-row-rules.md](./docs/features/database-row-rules.md) — `Fbmcp.Auth.Database`: separate database accounts, the setup step, and the rules that keep each user's rows apart in PostgreSQL.
- [docs/features/startup-integrity-and-hardening.md](./docs/features/startup-integrity-and-hardening.md) — Startup Ed25519 manifest and IL hash verification (`StartupIntegrity`) and release packaging scripts (`harden.mjs`, `verify-dist.mjs`).
- [docs/features/openapi-and-hosting.md](./docs/features/openapi-and-hosting.md) — OpenAPI document generation for `/v1/*`, who may call which path, health endpoint, and Kestrel limits.
- [docs/features/gateway.md](./docs/features/gateway.md) — `Fbmcp.Gateway`: sign-in, sessions, signed requests, passing requests on, and limits.
- [docs/features/accounts.md](./docs/features/accounts.md) — `Fbmcp.Accounts`: sign-up, emails through Brevo, and recovery of a lost second step.
- [docs/features/own-data-and-deletion.md](./docs/features/own-data-and-deletion.md) — The copy of a user's data, the deletion of an account across all services, keeping periods, and the accepted terms.
- [docs/features/service-identity.md](./docs/features/service-identity.md) — `Fbmcp.Auth.Identity`: certificates between services, who may call what, and one ID per request.
