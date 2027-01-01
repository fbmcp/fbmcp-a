// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace Fbmcp.Auth;

/// <summary>Keycloak refused an admin call: the reason is safe to log, never the token.</summary>
internal sealed class KeycloakAdminException(string message, HttpStatusCode status) : Exception(message)
{
    public HttpStatusCode Status { get; } = status;
}

/// <summary>
/// Requests to Keycloak's admin API, as fbmcp-a's service account. It signs in with the client credentials grant.
/// </summary>
internal sealed class KeycloakAdminApi(HttpClient http, IOptions<KeycloakOptions> options, IMemoryCache cache)
{
    /// <summary>
    /// Keycloak's admin API takes only tokens issued for it. The scope is optional for this client, so the tokens it
    /// exchanges for users never open that API.
    /// </summary>
    private const string AdminScope = "kc-admin-api";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>As <see cref="SendAsync"/>, but null when there is no such thing.</summary>
    public async Task<T?> TryAsync<T>(HttpMethod method, string path, CancellationToken ct)
    {
        try
        {
            return await SendAsync<T>(method, path, null, ct).ConfigureAwait(false);
        }
        catch (KeycloakAdminException e) when (e.Status == HttpStatusCode.NotFound)
        {
            return default;
        }
    }

    public async Task<T?> SendAsync<T>(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        using var attempt = new HttpRequestMessage(method, path);
        attempt.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await ServiceTokenAsync(ct).ConfigureAwait(false));
        if (body is not null)
        {
            attempt.Content = JsonContent.Create(body, options: Json);
        }
        using HttpResponseMessage response = await http.SendAsync(attempt, ct).ConfigureAwait(false);
        string text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new KeycloakAdminException($"Keycloak's admin API answered {(int)response.StatusCode} for {method} {path}.", response.StatusCode);
        }
        if (typeof(T) == typeof(object) || string.IsNullOrWhiteSpace(text))
        {
            return default;
        }
        return JsonSerializer.Deserialize<T>(text, Json);
    }

    /// <summary>A service-account token for the admin API, kept until shortly before it expires.</summary>
    private async Task<string> ServiceTokenAsync(CancellationToken ct)
    {
        const string key = "kc:service-token";
        if (cache.TryGetValue(key, out string? cached) && cached is not null)
        {
            return cached;
        }
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = options.Value.ClientId,
            ["scope"] = AdminScope,
        });
        using HttpResponseMessage response = await http.PostAsync(options.Value.ResolvedTokenEndpoint(), content, ct).ConfigureAwait(false);
        string body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new KeycloakAdminException($"Keycloak refused the service account of {options.Value.ClientId} ({(int)response.StatusCode}).", response.StatusCode);
        }
        TokenResponse? token = JsonSerializer.Deserialize<TokenResponse>(body, Json);
        if (token?.AccessToken is not { Length: > 0 } accessToken)
        {
            throw new KeycloakAdminException("Keycloak answered the service-account sign-in without an access token.", HttpStatusCode.BadGateway);
        }
        TimeSpan life = TimeSpan.FromSeconds(Math.Max(token.ExpiresIn, 0)) - TimeSpan.FromSeconds(30);
        if (life > TimeSpan.Zero)
        {
            cache.Set(key, accessToken, life);
        }
        return accessToken;
    }

    private sealed record TokenResponse(
        [property: JsonPropertyName("access_token")] string? AccessToken,
        [property: JsonPropertyName("expires_in")] int ExpiresIn);
}
