# Agent Guidelines for `fbmcp-a`

These rules apply to every agent reading, modifying, or documenting this repository.

## Documentation Rules

1. **Code is the sole source of truth.** Verify every endpoint, option name, header, claim, cache TTL, status code, and command directly against the source files, `.csproj`, `Directory.Build.props`, `global.json`, and CI workflows. Never rely on assumptions or stale comments.
2. **Document only implemented behavior.** Never add unimplemented items, roadmaps, or placeholders. Do not write words or markers such as "TODO", "TBD", "FIXME", "planned", "future", "coming soon", or "left for later".
3. **Keep `README.md` flat and concise.** `README.md` covers what `fbmcp-a` does, prerequisites, build/test/run commands, and links to `index.md`. Put detailed technical explanations in `docs/`.
4. **Keep `index.md` up to date.** Every time you add, rename, or remove a document anywhere in the repository, update `index.md` in the same change with a working relative link and a one-sentence description.
5. **One document per concrete feature.** Place feature documentation under `docs/features/<feature>.md`. Keep internal architecture in `docs/architecture.md` and suite-wide integration in `docs/system-architecture.md`.
6. **Writing style.** Use direct, technical, plain, grounded prose. Avoid rhetorical filler and marketing phrasing (never use "not only ... but also ...", "seamlessly", "leverages", "empowers", or similar padding).
7. **No documents in code comments.** Never name, link to, or cite a documentation file (`*.md`) in a code comment, docstring, or configuration-file comment. Write the reason in the comment itself. When you edit a comment that names one, remove the reference. Files the program reads or packages at run time are not documentation files.

## Repository Layout

- `fbmcp-a.slnx` — Solution file (`net10.0`, `TreatWarningsAsErrors=true`, `AnalysisLevel=latest-recommended`, `Version=4.1.0` in `Directory.Build.props`).
- `src/Fbmcp.Auth/` — ASP.NET Core Minimal API host (`Program.cs`, `Endpoints.cs`, `KeycloakOptions.cs`, `KeycloakTokenValidator.cs`, `KeycloakAdminClient.cs`, `TokenExchanger.cs`, `appsettings.json`).
- `src/Fbmcp.Auth.Client/` — Shared client library (`AuthApiClient.cs`, `AuthOptions.cs`, `AuthServiceCollectionExtensions.cs`, `AuthUser.cs`, `FbmcpAuthHandler.cs`, `FbmcpAuthTokenHandler.cs`).
- `shared/StartupIntegrity.cs` — Startup integrity verifier compiled into `Fbmcp.Auth`.
- `scripts/harden.mjs`, `scripts/verify-dist.mjs` — Release IL hardening, manifest signing, and dist verification scripts.
- `tests/Fbmcp.Auth.Tests/` — xUnit test suite (`ApiFactory.cs`, `ApiTests.cs`, `RoleTests.cs`, `TokenExchangerTests.cs`).

## Format and Lint

- Run `scripts/lint.sh --fix` after every change; `scripts/lint.sh` must pass. The release pipeline runs it as the `lint` job, and `.githooks/pre-commit` runs it before a commit in clones where `git config core.hooksPath .githooks` is set.
- The same `scripts/lint.sh` is used in every repository of the suite, with fixed tool versions. It skips vendored and generated files.

## Build and Verification Commands

- Build: `dotnet build fbmcp-a.slnx`
- Test: `dotnet test fbmcp-a.slnx -c Release`
- Regenerate OpenAPI snapshot after `/v1/*` changes: `FBMCPA_UPDATE_OPENAPI=1 dotnet test fbmcp-a.slnx`

When changing public contracts in `Fbmcp.Auth.Client`, check impact on downstream consumers in the suite (`fbmcp-c`, `fbmcp-crud`, `fbmcp-ai`).
