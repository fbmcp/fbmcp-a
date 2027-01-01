// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Fbmcp.Auth;

/// <summary>A token, and the user and roles it proves. Null: the token is not good for this audience.</summary>
internal interface ITokenValidator
{
    Task<AuthUser?> ValidateAsync(string token, string audience, CancellationToken ct);
}

/// <summary>
/// Checks a token against the realm's signing keys and reads the user's fbmcp roles from it. Whether it still counts is
/// what <see cref="LiveTokens"/> asks. Keycloak's keys are
/// fetched once and refreshed from the realm's OIDC metadata.
/// </summary>
internal sealed class KeycloakTokenValidator : ITokenValidator
{
    private readonly KeycloakOptions _options;
    private readonly ConfigurationManager<OpenIdConnectConfiguration> _configuration;
    private readonly JsonWebTokenHandler _handler = new();

    public KeycloakTokenValidator(IOptions<KeycloakOptions> options, IHttpClientFactory http)
    {
        _options = options.Value;
        ArgumentNullException.ThrowIfNull(http);
        var retriever = new HttpDocumentRetriever(http.CreateClient("keycloak-metadata"))
        {
            RequireHttps = true,
        };
        _configuration = new ConfigurationManager<OpenIdConnectConfiguration>(
            _options.ResolvedMetadataAddress().AbsoluteUri,
            new OpenIdConnectConfigurationRetriever(),
            retriever);
    }

    public async Task<AuthUser?> ValidateAsync(string token, string audience, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(audience) || token.Length > 16 * 1024)
        {
            return null;
        }
        OpenIdConnectConfiguration configuration;
        try
        {
            configuration = await _configuration.GetConfigurationAsync(ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or System.Net.Http.HttpRequestException)
        {
            throw new AuthBackendException($"Keycloak's signing keys cannot be read ({e.Message}).");
        }
        TokenValidationResult result = await _handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = _options.Authority,
            ValidateAudience = true,
            ValidAudience = audience,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromMinutes(1),
            IssuerSigningKeys = configuration.SigningKeys,
            NameClaimType = AuthClaims.UserName,
            RoleClaimType = AuthClaims.Role,
        }).ConfigureAwait(false);
        if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt)
        {
            return null;
        }
        return FromJwt(jwt, _options.RolesClient) is { } user
            ? user with { Client = jwt.TryGetClaim("azp", out System.Security.Claims.Claim? client) ? client.Value : null, ExpiresAt = new DateTimeOffset(DateTime.SpecifyKind(jwt.ValidTo, DateTimeKind.Utc)) }
            : null;
    }

    internal static AuthUser? FromJwt(JsonWebToken jwt, string rolesClient)
    {
        if (!jwt.TryGetClaim(AuthClaims.Subject, out System.Security.Claims.Claim? subClaim) || string.IsNullOrEmpty(subClaim.Value))
        {
            return null;
        }
        string sub = subClaim.Value;
        string name = jwt.TryGetClaim(AuthClaims.UserName, out System.Security.Claims.Claim? preferred) && preferred.Value.Length > 0 ? preferred.Value
            : jwt.TryGetClaim("client_id", out System.Security.Claims.Claim? cid) && cid.Value.Length > 0 ? cid.Value
            : jwt.TryGetClaim("azp", out System.Security.Claims.Claim? azp) && azp.Value.Length > 0 ? azp.Value
            : sub;
        string? access = jwt.TryGetClaim("resource_access", out System.Security.Claims.Claim? accessClaim) ? accessClaim.Value : null;
        IReadOnlyList<string>? workspaces = ParseWorkspaces(jwt);
        return new AuthUser(sub, name, KeycloakRoles.Of(access, rolesClient), workspaces)
        {
            SignedInAt = jwt.TryGetPayloadValue(AuthClaims.SignedInAt, out long at) && at > 0 ? DateTimeOffset.FromUnixTimeSeconds(at) : null,
        };
    }

    private static List<string>? ParseWorkspaces(JsonWebToken jwt)
    {
        List<string> values = [];
        foreach (System.Security.Claims.Claim c in jwt.Claims)
        {
            if (!string.Equals(c.Type, AuthClaims.WorkspacesClaim, StringComparison.Ordinal))
            {
                continue;
            }
            string raw = c.Value.Trim();
            if (raw.Length == 0) continue;
            if (raw.StartsWith('['))
            {
                try
                {
                    List<string>? arr = System.Text.Json.JsonSerializer.Deserialize<List<string>>(raw);
                    if (arr is not null)
                    {
                        values.AddRange(arr.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()));
                    }
                }
                catch (System.Text.Json.JsonException)
                {
                    // Ignore malformed claim JSON.
                }
            }
            else
            {
                values.AddRange(raw.Split([',', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            }
        }
        List<string> distinct = [.. values.Distinct(StringComparer.OrdinalIgnoreCase)];
        return distinct.Count > 0 ? distinct : null;
    }
}
