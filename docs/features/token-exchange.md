# Token Exchange

Backend services do not forward a caller's token directly to another service with a different audience. Instead, they call `POST /internal/v1/exchange` so `fbmcp-a` performs an RFC 8693 standard token exchange against Keycloak and returns a new access token for the same user scoped to the target audience.

## Endpoint

- **Route**: `POST /internal/v1/exchange` (`exchangeToken`)
- **Authentication**: Requires the `X-Fbmcp-Auth-Secret` header matching `Auth:ServiceSecret`, verified in constant time by `InternalSecretFilter`. Missing or wrong secrets return `401 Unauthorized`.
- **CORS**: Not enabled on `/internal/v1/*`.

### Request Body (`ExchangeRequest`)

```json
{
  "subjectToken": "<caller-jwt>",
  "audience": "fbmcp-mcp"
}
```

### Responses

- `200 OK` (`ExchangeResponse`):

```json
{
  "accessToken": "<exchanged-jwt>",
  "expiresIn": 300
}
```

- `400 Bad Request`: Returned as ProblemDetails when `subjectToken` or `audience` is null or empty.
- `502 Bad Gateway`: Returned as ProblemDetails when Keycloak rejects the exchange or returns a response without `access_token` (`AuthBackendException`).

## RFC 8693 Exchange Flow (`TokenExchanger`)

`TokenExchanger` (`src/Fbmcp.Auth/TokenExchanger.cs`) implements `ITokenExchanger` and posts a `application/x-www-form-urlencoded` request to `KeycloakOptions.ResolvedTokenEndpoint()` (`Keycloak:TokenEndpoint` if set, otherwise `{Keycloak:Authority}/protocol/openid-connect/token`):

| Form Field | Value |
| --- | --- |
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `client_id` | `Keycloak:ClientId` (default `fbmcp-a`) |
| `client_secret` | `Keycloak:ClientSecret` |
| `subject_token` | Caller's JWT |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:access_token` |
| `requested_token_type` | `urn:ietf:params:oauth:token-type:access_token` |
| `audience` | Requested target `audience` |
| `audience` (second entry) | `Keycloak:RolesClient` (added when non-empty and different from `audience`) |

### Dual-Audience Role Preservation

In Keycloak, an exchanged token only includes `resource_access` roles for the requested audiences. Because suite roles (`viewer`, `operator`, `admin`) belong to `Keycloak:RolesClient` (`fbmcp-a`), requesting only `audience=fbmcp-crud` would omit `resource_access["fbmcp-a"].roles` and cause the downstream service to reject the caller.

When `Keycloak:RolesClient` is non-empty and differs from the requested `audience`, `TokenExchanger` appends a second `audience` form field with `Keycloak:RolesClient`. When the target `audience` equals `Keycloak:RolesClient`, only one `audience` field is sent.

## In-Memory Caching

Exchanged tokens are cached in `IMemoryCache` inside `TokenExchanger`:

- **Cache key**: `tx:<audience>:<SHA256-hex(subjectToken)>`
- **TTL**: `TimeSpan.FromSeconds(Math.Max(expiresIn, 0)) - TimeSpan.FromSeconds(30)`
- **Condition**: Stored only when the computed lifetime is greater than `TimeSpan.Zero`.

## Error Handling and Secret Hygiene

When Keycloak returns a non-success HTTP status code, `TokenExchanger.Detail` attempts to deserialize the response body for `error` and `error_description` fields only. Non-JSON bodies are discarded so unexpected response payloads or tokens are never echoed into exception messages or HTTP `502` responses.

## Configuration

| Setting | Default | Purpose |
| --- | --- | --- |
| `Keycloak:Authority` | `""` | Base realm URL used to derive the token endpoint when `TokenEndpoint` is unset. |
| `Keycloak:TokenEndpoint` | `null` | Optional override URL for Keycloak's token endpoint (used inside Docker). |
| `Keycloak:ClientId` | `"fbmcp-a"` | Confidential client ID performing the exchange. |
| `Keycloak:ClientSecret` | `""` | Secret for `Keycloak:ClientId`. |
| `Keycloak:RolesClient` | `"fbmcp-a"` | Client whose roles must be preserved on exchanged tokens. |

## Tests

Covered in `tests/Fbmcp.Auth.Tests/TokenExchangerTests.cs` (verifying dual `audience` form fields for `fbmcp-crud` vs. single `audience` for `fbmcp-a`) and `tests/Fbmcp.Auth.Tests/ApiTests.cs` (`The_token_exchange_answers_with_the_new_token`).
