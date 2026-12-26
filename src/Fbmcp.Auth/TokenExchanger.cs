// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace Fbmcp.Auth;

/// <summary>Exchanges a user's token for one of the same user for another audience.</summary>
internal interface ITokenExchanger
{
    Task<(string AccessToken, int ExpiresIn)> ExchangeAsync(string subjectToken, string audience, CancellationToken ct);
}

/// <summary>
/// Keycloak's standard token exchange (RFC 8693), as fbmcp-a's own client: a module gets a token of the same user
/// for the next service, with the same roles. The caller's token is never sent on.
/// <para>
/// A token exchanged for one audience carries that client's roles only, and the fbmcp roles belong to
/// <see cref="KeycloakOptions.RolesClient"/>. So that client is asked for too: without it the next service sees a user
/// with no role and refuses.
/// </para>
/// </summary>
internal sealed class TokenExchanger(HttpClient http, IOptions<KeycloakOptions> options, IMemoryCache cache) : ITokenExchanger
{
    private const string GrantType = "urn:ietf:params:oauth:grant-type:token-exchange";
    private const string AccessTokenType = "urn:ietf:params:oauth:token-type:access_token";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly TimeSpan Margin = TimeSpan.FromSeconds(30);
    private readonly KeycloakOptions _options = options.Value;

    /// <summary>A token for <paramref name="audience"/> and how long Keycloak says it lasts.</summary>
    public async Task<(string AccessToken, int ExpiresIn)> ExchangeAsync(string subjectToken, string audience, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrEmpty(subjectToken);
        ArgumentException.ThrowIfNullOrEmpty(audience);
        string key = "tx:" + audience + ":" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(subjectToken)));
        if (cache.TryGetValue(key, out CachedToken? cached) && cached is not null)
        {
            return (cached.AccessToken, cached.ExpiresIn);
        }
        List<KeyValuePair<string, string>> fields =
        [
            new("grant_type", GrantType),
            new("client_id", _options.ClientId),
            new("client_secret", _options.ClientSecret),
            new("subject_token", subjectToken),
            new("subject_token_type", AccessTokenType),
            new("requested_token_type", AccessTokenType),
            new("audience", audience),
        ];
        if (_options.RolesClient.Length > 0 && !string.Equals(_options.RolesClient, audience, StringComparison.Ordinal))
        {
            fields.Add(new("audience", _options.RolesClient));
        }
        using var form = new FormUrlEncodedContent(fields);
        using HttpResponseMessage response = await http.PostAsync(_options.ResolvedTokenEndpoint(), form, ct).ConfigureAwait(false);
        string body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new AuthBackendException($"Keycloak refused a token for {audience} ({(int)response.StatusCode}{Detail(body)}).");
        }
        TokenResponse? token = JsonSerializer.Deserialize<TokenResponse>(body, Json);
        if (token?.AccessToken is not { Length: > 0 } accessToken)
        {
            throw new AuthBackendException("Keycloak answered the token exchange without an access token.");
        }
        TimeSpan life = TimeSpan.FromSeconds(Math.Max(token.ExpiresIn, 0)) - Margin;
        if (life > TimeSpan.Zero)
        {
            cache.Set(key, new CachedToken(accessToken, token.ExpiresIn), life);
        }
        return (accessToken, token.ExpiresIn);
    }

    private static string Detail(string body)
    {
        try
        {
            TokenError? e = JsonSerializer.Deserialize<TokenError>(body, Json);
            return e?.Error is { Length: > 0 } error ? ", " + (e.Description is { Length: > 0 } d ? $"{error}: {d}" : error) : "";
        }
        catch (JsonException)
        {
            // Not JSON: keep the status only. The body may hold anything, so it is not repeated.
            return "";
        }
    }

    private sealed record CachedToken(string AccessToken, int ExpiresIn);

    private sealed record TokenResponse(
        [property: JsonPropertyName("access_token")] string? AccessToken,
        [property: JsonPropertyName("expires_in")] int ExpiresIn);

    private sealed record TokenError(
        [property: JsonPropertyName("error")] string? Error,
        [property: JsonPropertyName("error_description")] string? Description);
}
