# Documentation Index

Map of all documentation in `fbmcp-a`.

## Repository Overview and Rules

- [README.md](./README.md) — Starter overview of `fbmcp-a`, prerequisites, and build, test, and run commands.
- [AGENTS.md](./AGENTS.md) — Mandatory rules for agents modifying or documenting this repository, plus layout and verification commands.

## Architecture

- [docs/architecture.md](./docs/architecture.md) — Internal architecture of `Fbmcp.Auth`, `Fbmcp.Auth.Client`, Keycloak integration, middleware, caching, and security controls.
- [docs/system-architecture.md](./docs/system-architecture.md) — How `fbmcp-a` fits into the `fbmcp-suite` deployment topology, network isolation, service consumers, audiences, and token exchange chains.

## Features

- [docs/features/token-introspection.md](./docs/features/token-introspection.md) — JWT signature, issuer, audience, and lifetime verification, role extraction, service account naming, and workspace claim parsing.
- [docs/features/token-exchange.md](./docs/features/token-exchange.md) — RFC 8693 standard token exchange with dual-audience role preservation and in-memory token caching.
- [docs/features/user-and-role-management.md](./docs/features/user-and-role-management.md) — Portal `/v1` user, role, and service account endpoints, internal batch user lookup, Keycloak Admin API client, and the `viewer`/`operator`/`admin` role hierarchy.
- [docs/features/auth-client-sdk.md](./docs/features/auth-client-sdk.md) — `Fbmcp.Auth.Client` integration library: ASP.NET Core authentication handler, authorization policies, cached introspection with outage fallback, and outbound token-exchange handler.
- [docs/features/startup-integrity-and-hardening.md](./docs/features/startup-integrity-and-hardening.md) — Startup Ed25519 manifest and IL hash verification (`StartupIntegrity`) and release packaging scripts (`harden.mjs`, `verify-dist.mjs`).
- [docs/features/openapi-cors-and-hosting.md](./docs/features/openapi-cors-and-hosting.md) — OpenAPI document generation for `/v1/*`, portal CORS configuration, health endpoint, Kestrel limits, and Windows Service hosting.
