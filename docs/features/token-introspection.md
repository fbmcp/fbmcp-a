# Token Introspection

`fbmcp-a` validates JWT access tokens on behalf of every backend service in the suite through `POST /internal/v1/introspect`. Services do not download Keycloak JWKS or hold Keycloak credentials; they send the caller's bearer token and their own expected audience to `fbmcp-a` and receive an active/inactive result with identity, role, and workspace claims.

## Endpoint

- **Route**: `POST /internal/v1/introspect` (`introspectToken`)
- **Authentication**: The certificate of the calling service. `CallerRights.cs` says what each service may ask; anything else is `403`. A service may ask only about tokens for its own audience.

### Request Body (`IntrospectRequest`)

```json
{
  "token": "<jwt>",
  "audience": "fbmcp-c"
}
```

### Response Body (`IntrospectResponse`)

`client` is the Keycloak client the token was made for: `fbmcp-a` for a token that was exchanged between services.

Active token (`200 OK`):

```json
{
  "active": true,
  "userId": "user-carol",
  "userName": "carol",
  "roles": ["operator"],
  "workspaces": ["payments", "terminals"],
  "expiresAt": "2026-01-01T12:05:00+00:00",
  "client": "fbmcp-a"
}
```

Inactive, malformed, expired, wrong-audience, or missing-parameter token (`200 OK`):

```json
{
  "active": false,
  "userId": null,
  "userName": null,
  "roles": null,
  "workspaces": null,
  "expiresAt": null
}
```

If Keycloak OIDC metadata or signing keys cannot be fetched, the endpoint catches `AuthBackendException` and returns `502 Bad Gateway` with ProblemDetails.

## JWT Validation (`KeycloakTokenValidator`)

`KeycloakTokenValidator` (`src/Fbmcp.Auth/KeycloakTokenValidator.cs`) implements `ITokenValidator`:

1. **Input bounds**: Returns `null` (inactive) immediately if `token` or `audience` is empty, or if `token.Length > 16 * 1024` (16 KB).
2. **OIDC metadata and signing keys**: Uses `ConfigurationManager<OpenIdConnectConfiguration>` backed by the named `keycloak-metadata` `HttpClient` and `HttpDocumentRetriever` (HTTPS only). Metadata is fetched from `Keycloak:MetadataAddress` if set, or `{Keycloak:Authority}/.well-known/openid-configuration`. Transport or retrieval failures throw `AuthBackendException`.
3. **Token verification**: Validates the JWT with `JsonWebTokenHandler.ValidateTokenAsync` using:
   - `ValidateIssuer = true`, `ValidIssuer = Keycloak:Authority`
   - `ValidateAudience = true`, `ValidAudience = audience` (the audience requested by the calling service)
   - `ValidateLifetime = true`, `ClockSkew = TimeSpan.FromMinutes(1)`
   - `IssuerSigningKeys = configuration.SigningKeys`
   - `NameClaimType = "preferred_username"`, `RoleClaimType = "role"`

Any validation failure returns `null`, which `Endpoints.Introspect` maps to `IntrospectResponse.Inactive`.

## Whether It Still Counts (`LiveTokens`)

A genuine token can belong to a session that has ended. After the checks above, `KeycloakTokenState` asks Keycloak's own introspection endpoint. The token is inactive when its session has ended or its user is disabled or gone. The roles are those that the token names and the user still has, so a removed role is gone with the next request. Nothing of this is kept in memory.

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
| `Keycloak:RolesClient` | `"fbmcp-a"` | Keycloak client key inside `resource_access` from which roles are read. |

## Tests

Covered in `tests/Fbmcp.Auth.Tests/ApiTests.cs` (`A_token_says_whose_it_is_until_its_session_ends`, `A_user_who_was_removed_is_refused_at_once`, `Service_account_token_resolves_client_name_and_workspace_scope`) and `tests/Fbmcp.Auth.Tests/RoleTests.cs` (`Roles_are_read_from_the_roles_client_only`).
