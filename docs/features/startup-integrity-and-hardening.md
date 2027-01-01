# Startup Integrity and Release Hardening

`Fbmcp.Auth`, `Fbmcp.Gateway` and `Fbmcp.Accounts` embed a startup integrity verifier (`shared/StartupIntegrity.cs`) and ship with Node.js release scripts (`scripts/harden.mjs`, `scripts/verify-dist.mjs`) used by `.github/workflows/ci.yml` and `.github/workflows/release.yml` to harden, sign, and verify self-contained release artifacts.

## Startup Verification (`StartupIntegrity`)

`Fbmcp.Auth.csproj` compiles `../../shared/StartupIntegrity.cs` into `Fbmcp.Auth` and injects three `AssemblyMetadata` attributes at build time:

- `FbmcpIntegrityEnforce` (defaults to `false`; set to `true` in release publish)
- `FbmcpIntegrityKeyId`
- `FbmcpIntegrityPublicKeyHex` (32-byte Ed25519 public key as 64 hex characters)

When `FbmcpIntegrityEnforce=true` in `Release` builds, `Fbmcp.Auth.csproj` also sets `DebugType=none` and `DebugSymbols=false`.

At the top of `Program.cs`, `Fbmcp.Integrity.StartupIntegrity.VerifyOnStartup("fbmcp-a")` executes before `WebApplication.CreateBuilder(args)`:

1. **Idempotency**: Returns immediately if already verified (`_verified == 1`).
2. **Ed25519 self-test**: `VerifyCryptoSelfTest()` verifies a known RFC 8032 Ed25519 test vector (empty message) and confirms that flipping a bit in the signature fails verification.
3. **Manifest presence**: Checks for `integrity.json` in `AppContext.BaseDirectory`.
   - If absent and `FbmcpIntegrityEnforce` is `false`, returns without error (local development and tests).
   - If absent and `FbmcpIntegrityEnforce` is `true`, throws `InvalidOperationException`.
4. **Envelope and signature validation (`VerifyDirectory`)**:
   - Reads the pinned `FbmcpIntegrityKeyId` and `FbmcpIntegrityPublicKeyHex` from assembly metadata.
   - Deserializes `integrity.json` (`{ token, kid }`) using source-generated `IntegrityJsonContext`.
   - Confirms `envelope.Kid` matches the pinned `kid` (when pinned `kid` is non-empty).
   - Validates the token format `FBMINT1.<base64url-payload>.<base64url-signature>` (64-byte signature).
   - Verifies the Ed25519 signature over `UTF8("FBMINT1.<base64url-payload>")` using the embedded `Ed25519Verifier`.
5. **Payload and file checks**:
   - Confirms `v == 1`, `product` is the program's own (`fbmcp-a` or `fbmcp-gateway`), `payload.kid == envelope.kid`, and `files` is non-empty.
   - Rejects any relative path containing `..` or rooted paths.
   - Reads every listed file, checks exact byte length (`size`), and compares `SHA512.HashData(content)` against `sha512` using `CryptographicOperations.FixedTimeEquals`.
6. **Method IL hash checks (`VerifyIlHashes`)**:
   - When `payload.ilHashes` is non-empty, parses each `<dllName>|<FullType>::<MethodName>` entry.
   - Opens the target assembly with `PEReader` and `MetadataReader`, locates the method's IL body bytes, and compares lowercase hex `SHA-512` against the manifest value.

Both `StartupIntegrity.VerifyOnStartup` and `Ed25519Verifier.Verify` are annotated with `[Obfuscation(Exclude = true, Feature = "renaming")]`.

## Release Hardening Script (`scripts/harden.mjs`)

Requires Node.js and environment variable `INTEGRITY_SIGNING_KEY` (accepted as PKCS#8 PEM, 64-char hex seed, 32-byte base64url/base64 seed, or DER base64). `INTEGRITY_KEY_ID` defaults to `ci-2026-01`.

### Modes

- Print public key metadata (used before `dotnet publish` so the key can be pinned into assembly metadata):
  ```bash
  node scripts/harden.mjs --print-pubkey
  ```
  Outputs `{ "kid": "...", "publicKeyHex": "..." }`.

- Harden and sign a published directory:
  ```bash
  node scripts/harden.mjs --dir <publishDir> --product fbmcp-a --assembly Fbmcp.Auth.dll --version <X.Y.Z>
  ```

### Steps Performed by `harden.mjs`

1. Strips debug artifacts (`.pdb`, `.dbg` files and `.dSYM` directories) recursively.
2. Runs `tools/IlHardenTool` (`--obfuscate` with a timestamp seed, then `--il-hashes`) to obfuscate the assembly and compute SHA-512 hashes of protected method IL bodies.
3. Collects all remaining files under `--dir` except `integrity.json`, `LICENSE`, `README.md`, and `appsettings*.json`, computing each file's `sha512` (base64url) and byte `size`.
4. Signs `FBMINT1.<base64url-payload>` with Ed25519 and writes `integrity.json`.

## Distribution Verification Script (`scripts/verify-dist.mjs`)

```bash
node scripts/verify-dist.mjs --dir <publishDir> --product fbmcp-a
```

Requires `INTEGRITY_SIGNING_KEY` (derives the trusted public key from it) and verifies:

1. `integrity.json` exists.
2. No `.pdb`, `.dbg`, or `.dSYM` debug artifacts remain anywhere in `--dir`.
3. `integrity.json` uses `FBMINT1` format, `v == 1`, and matches `--product`.
4. The Ed25519 signature verifies against the trusted public key.
5. Every file entry in `payload.files` exists on disk with matching byte length and base64url SHA-512 digest.
6. `payload.ilHashes` is non-empty.
7. A negative tamper check (flipping the first byte of the signature) fails verification.

## CI and Release Workflows

- `.github/workflows/release.yml` runs on pushes of tags matching `v[0-9]+.[0-9]+.[0-9]+`, verifies the tag matches `<Version>` in `Directory.Build.props`, calls `ci.yml`, validates `<component>-<VERSION>-<platform>.<ext>` archive naming, generates `<repo>-<VERSION>-SHA256SUMS.txt`, and creates the GitHub Release.
- `.github/workflows/ci.yml` runs `dotnet test fbmcp-a.slnx -c Release`, extracts the public key via `harden.mjs --print-pubkey`, publishes self-contained builds of both programs for `linux-x64` and `linux-arm64` with `FbmcpIntegrityEnforce=true`, copies `LICENSE` and `docs/api/auth.openapi.json` into each bundle, runs `harden.mjs` and `verify-dist.mjs`, and archives `.tar.gz`.
