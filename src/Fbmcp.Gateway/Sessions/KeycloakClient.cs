// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Fbmcp.Gateway.Sessions;

/// <summary>Keycloak gave no usable answer.</summary>
internal sealed class SignInServiceException(string message) : Exception(message);

/// <summary>What Keycloak gives for a sign-in or a refresh.</summary>
/// <param name="EndsAt">When the session ends, unless it is refreshed before.</param>
internal sealed record Granted(SessionTokens Tokens, DateTimeOffset EndsAt, string? IdToken);

/// <summary>Who signed in, and Keycloak's id of the session.</summary>
internal sealed record SignedIn(string UserId, string KeycloakSession);

/// <summary>
/// The gateway's own client at Keycloak: the sign-in with a code (OAuth 2.0 with PKCE, OpenID Connect) and its refresh.
/// Keycloak knows the gateway by its certificate.
/// </summary>
internal sealed class KeycloakClient
{
    public const string HttpClientName = "keycloak";

    private readonly GatewayOptions _options;
    private readonly IHttpClientFactory _http;
    private readonly TimeProvider _time;
    private readonly ConfigurationManager<OpenIdConnectConfiguration> _configuration;
    private readonly JsonWebTokenHandler _handler = new();

    public KeycloakClient(GatewayOptions options, IHttpClientFactory http, TimeProvider time)
    {
        (_options, _http, _time) = (options, http, time);
        _configuration = new ConfigurationManager<OpenIdConnectConfiguration>(
            options.Metadata.AbsoluteUri,
            new OpenIdConnectConfigurationRetriever(),
            new HttpDocumentRetriever(http.CreateClient(HttpClientName)) { RequireHttps = true });
    }

    /// <summary>Where the browser signs in. State, nonce and PKCE all come from the secret in the browser's cookie.</summary>
    /// <param name="again">Keycloak asks for password and second factor also when it knows the browser.</param>
    public string SignInAddress(SessionSecret attempt, bool again) => QueryHelpers.AddQueryString(_options.AuthorizationEndpoint, new Dictionary<string, string?>
    {
        ["client_id"] = _options.ClientId,
        ["response_type"] = "code",
        ["scope"] = "openid",
        ["redirect_uri"] = _options.Callback,
        ["state"] = attempt.Derive("state"),
        ["nonce"] = attempt.Derive("nonce"),
        ["code_challenge"] = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(attempt.Derive("verifier")))),
        ["code_challenge_method"] = "S256",
        ["prompt"] = again ? "login" : null,
    });

    /// <summary>The tokens for a code; null when Keycloak does not accept it.</summary>
    public Task<Granted?> RedeemAsync(string code, SessionSecret attempt, CancellationToken ct) => AskAsync(
        [
            new("grant_type", "authorization_code"),
            new("client_id", _options.ClientId),
            new("code", code),
            new("redirect_uri", _options.Callback),
            new("code_verifier", attempt.Derive("verifier")),
        ], ct);

    /// <summary>New tokens; null when the session has ended or its user may not sign in any more.</summary>
    public Task<Granted?> RefreshAsync(string refreshToken, CancellationToken ct) => AskAsync(
        [
            new("grant_type", "refresh_token"),
            new("client_id", _options.ClientId),
            new("refresh_token", refreshToken),
        ], ct);

    /// <summary>Whom the id token names; null unless Keycloak made it for this gateway and this very sign-in.</summary>
    public async Task<SignedIn?> ReadAsync(string? idToken, SessionSecret attempt, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(idToken))
        {
            return null;
        }
        OpenIdConnectConfiguration configuration;
        try
        {
            configuration = await _configuration.GetConfigurationAsync(ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or HttpRequestException)
        {
            throw new SignInServiceException($"Keycloak's signing keys cannot be read ({e.Message}).");
        }
        TokenValidationResult result = await _handler.ValidateTokenAsync(idToken, new TokenValidationParameters
        {
            ValidIssuer = _options.Authority,
            ValidAudience = _options.ClientId,
            ClockSkew = TimeSpan.FromMinutes(1),
            IssuerSigningKeys = configuration.SigningKeys,
        }).ConfigureAwait(false);
        if (!result.IsValid || result.SecurityToken is not JsonWebToken token)
        {
            return null;
        }
        string Claim(string name) => token.TryGetClaim(name, out System.Security.Claims.Claim? claim) ? claim.Value : "";
        return Claim("sub") is { Length: > 0 } user && Claim("sid") is { Length: > 0 } session
            && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(Claim("nonce")), Encoding.UTF8.GetBytes(attempt.Derive("nonce")))
            ? new SignedIn(user, session)
            : null;
    }

    private async Task<Granted?> AskAsync(List<KeyValuePair<string, string>> fields, CancellationToken ct)
    {
        DateTimeOffset now = _time.GetUtcNow();
        using var form = new FormUrlEncodedContent(fields);
        try
        {
            using HttpResponseMessage response = await _http.CreateClient(HttpClientName).PostAsync(_options.TokenEndpoint, form, ct).ConfigureAwait(false);
            if (response.StatusCode == System.Net.HttpStatusCode.BadRequest
                && (await response.Content.ReadFromJsonAsync<Refusal>(ct).ConfigureAwait(false))?.Error == "invalid_grant")
            {
                return null;
            }
            if (!response.IsSuccessStatusCode)
            {
                throw new SignInServiceException($"Keycloak refused the gateway ({(int)response.StatusCode}).");
            }
            Answer? answer = await response.Content.ReadFromJsonAsync<Answer>(ct).ConfigureAwait(false);
            return answer is { AccessToken.Length: > 0, RefreshToken.Length: > 0 }
                ? new Granted(
                    new SessionTokens(answer.AccessToken, answer.RefreshToken, now.AddSeconds(answer.ExpiresIn)),
                    now.AddSeconds(answer.RefreshExpiresIn), answer.IdToken)
                : throw new SignInServiceException("Keycloak answered without tokens.");
        }
        catch (Exception e) when (e is HttpRequestException or JsonException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            throw new SignInServiceException($"Keycloak did not answer ({e.Message}).");
        }
    }

    private sealed record Refusal([property: JsonPropertyName("error")] string? Error);

    private sealed record Answer(
        [property: JsonPropertyName("access_token")] string? AccessToken,
        [property: JsonPropertyName("refresh_token")] string? RefreshToken,
        [property: JsonPropertyName("id_token")] string? IdToken,
        [property: JsonPropertyName("expires_in")] int ExpiresIn,
        [property: JsonPropertyName("refresh_expires_in")] int RefreshExpiresIn);
}
