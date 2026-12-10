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
/// Checks a token against the realm's signing keys and reads the user's fbmcp roles from it. Keycloak's keys are
/// fetched once and refreshed from the realm's OIDC metadata (docs/architecture.md).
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
            RequireHttps = _options.RequireHttpsMetadata,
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
        string? sub = jwt.GetClaim(AuthClaims.Subject)?.Value;
        if (string.IsNullOrEmpty(sub))
        {
            return null;
        }
        string name = jwt.GetClaim(AuthClaims.UserName)?.Value is { Length: > 0 } n ? n : sub;
        string? access = jwt.GetClaim("resource_access")?.Value;
        return new AuthUser(sub, name, KeycloakRoles.Of(access, _options.RolesClient, _options.LegacyRolesClient));
    }
}

/// <summary>The secret every module sends on fbmcp-a's internal calls (<c>Auth:ServiceSecret</c>).</summary>
internal sealed class ServiceAuthOptions
{
    public const string Section = "Auth";

    public string ServiceSecret { get; set; } = "";
}

/// <summary>Refuses an internal call whose <see cref="AuthApiClient.SecretHeader"/> is not the shared secret.</summary>
internal sealed class InternalSecretFilter(IOptions<ServiceAuthOptions> options) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(next);
        string secret = options.Value.ServiceSecret;
        string sent = context.HttpContext.Request.Headers[AuthApiClient.SecretHeader].ToString();
        byte[] a = System.Text.Encoding.UTF8.GetBytes(secret);
        byte[] b = System.Text.Encoding.UTF8.GetBytes(sent);
        if (secret.Length == 0 || a.Length != b.Length || !System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(a, b))
        {
            return TypedResults.Problem("The shared secret is missing or wrong.", statusCode: StatusCodes.Status401Unauthorized);
        }
        return await next(context).ConfigureAwait(false);
    }
}
