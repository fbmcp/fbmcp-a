# Token Introspection

`fbmcp-a` validates JWT access tokens on behalf of every backend service in the suite through `POST /internal/v1/introspect`. Services do not download Keycloak JWKS or hold Keycloak credentials; they send the caller's bearer token and their own expected audience to `fbmcp-a` and receive an active/inactive result with identity, role, and workspace claims.

## Endpoint

- **Route**: `POST /internal/v1/introspect` (`introspectToken`)
- **Authentication**: Requires the `X-Fbmcp-Auth-Secret` header matching `Auth:ServiceSecret`, verified in constant time by `InternalSecretFilter` (`CryptographicOperations.FixedTimeEquals`). Missing or invalid secrets return `401 Unauthorized` with ProblemDetails.
- **CORS**: Not enabled on `/internal/v1/*`.

### Request Body (`IntrospectRequest`)

```json
{
  "token": "<jwt>",
  "audience": "fbmcp-c"
}
```

### Response Body (`IntrospectResponse`)

Active token (`200 OK`):

```json
{
  "active": true,
  "userId": "user-carol",
  "userName": "carol",
  "roles": ["operator"],
  "workspaces": ["payments", "terminals"]
}
```

Inactive, malformed, expired, wrong-audience, or missing-parameter token (`200 OK`):

```json
{
  "active": false,
  "userId": null,
  "userName": null,
  "roles": null,
  "workspaces": null
}
```

If Keycloak OIDC metadata or signing keys cannot be fetched, the endpoint catches `AuthBackendException` and returns `502 Bad Gateway` with ProblemDetails.

## JWT Validation (`KeycloakTokenValidator`)

`KeycloakTokenValidator` (`src/Fbmcp.Auth/KeycloakTokenValidator.cs`) implements `ITokenValidator`:

1. **Input bounds**: Returns `null` (inactive) immediately if `token` or `audience` is empty, or if `token.Length > 16 * 1024` (16 KB).
2. **OIDC metadata and signing keys**: Uses `ConfigurationManager<OpenIdConnectConfiguration>` backed by the named `keycloak-metadata` `HttpClient` and `HttpDocumentRetriever` (`RequireHttps = Keycloak:RequireHttpsMetadata`, default `true`). Metadata is fetched from `Keycloak:MetadataAddress` if set, or `{Keycloak:Authority}/.well-known/openid-configuration`. Transport or retrieval failures throw `AuthBackendException`.
3. **Token verification**: Validates the JWT with `JsonWebTokenHandler.ValidateTokenAsync` using:
   - `ValidateIssuer = true`, `ValidIssuer = Keycloak:Authority`
   - `ValidateAudience = true`, `ValidAudience = audience` (the audience requested by the calling service)
   - `ValidateLifetime = true`, `ClockSkew = TimeSpan.FromMinutes(1)`
   - `IssuerSigningKeys = configuration.SigningKeys`
   - `NameClaimType = "preferred_username"`, `RoleClaimType = "role"`

Any validation failure returns `null`, which `Endpoints.Introspect` maps to `IntrospectResponse.Inactive`.

## Claim Mapping (`KeycloakTokenValidator.FromJwt`)

For a valid `JsonWebToken`, `FromJwt` constructs an `AuthUser`:

- **Subject (`UserId`)**: Read from `sub`. If `sub` is missing or empty, the token is treated as inactive (`null`).
- **Display or Client Name (`UserName`)**: Resolved in order of first non-empty claim:
  1. `preferred_username` (human user tokens)
  2. `client_id` (service account tokens)
  3. `azp` (authorized party fallback)
  4. `sub` (final fallback)
- **Roles (`Roles`)**: Extracted by `KeycloakRoles.Of(resource_access, Keycloak:RolesClient)`. It parses the JSON string in the `resource_access` claim, reads `<RolesClient>.roles` (default client `fbmcp-a`), ignores unknown role names and malformed JSON, and returns the matched roles ordered by `AuthRoles.All` (`viewer`, `operator`, `admin`).
- **Workspace Scope (`Workspaces`)**: Parsed from all `fbmcp_workspaces` claims on the JWT:
  - If a claim value starts with `[`, it is deserialized as a JSON string array.
  - Otherwise, it is split on commas and spaces with trimming and empty entries removed.
  - Values are deduplicated case-insensitively (`StringComparer.OrdinalIgnoreCase`).
  - Returns `null` when no workspace values are present (unrestricted access).

## Configuration

| Setting | Default | Purpose |
| --- | --- | --- |
| `Keycloak:Authority` | `""` (required outside `Testing`) | Expected JWT `iss` claim and default base URL for OIDC metadata. |
| `Keycloak:MetadataAddress` | `null` | Optional internal OIDC discovery URL (used in Docker when internal URL differs from public `Authority`). |
| `Keycloak:RequireHttpsMetadata` | `true` | Controls HTTPS requirement in `HttpDocumentRetriever`. |
| `Keycloak:RolesClient` | `"fbmcp-a"` | Keycloak client key inside `resource_access` from which roles are read. |
| `Auth:ServiceSecret` | `""` (required) | Shared secret required in `X-Fbmcp-Auth-Secret` for `/internal/v1/*`. |

## Tests

Covered in `tests/Fbmcp.Auth.Tests/ApiTests.cs` (`Internal_calls_need_the_shared_secret`, `Introspect_returns_the_user_and_stays_inactive_for_a_foreign_audience`, `Service_account_token_resolves_client_name_and_workspace_scope`) and `tests/Fbmcp.Auth.Tests/RoleTests.cs` (`Roles_are_read_from_the_roles_client_only`).
