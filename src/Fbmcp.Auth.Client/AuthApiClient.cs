// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace Fbmcp.Auth;

/// <summary>fbmcp-a could not be asked: it is unreachable, refused this service, or sent something else.</summary>
public sealed class AuthServiceException(string message) : Exception(message);

/// <summary>A user id and name, as the share dialog shows them.</summary>
public sealed record AuthUserName(string UserId, string UserName);

/// <summary>
/// The module's one way to fbmcp-a: it checks a token, exchanges it for another audience, and looks up user names.
/// </summary>
public class AuthApiClient(HttpClient http, IMemoryCache cache, IOptions<AuthOptions> options)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly AuthOptions _options = options.Value;

    /// <summary>
    /// The user a live token belongs to, or null when the token is unknown, expired, for another audience, or when its user
    /// signed out or was removed. The answer is never remembered, so what an admin changes counts from the next request on.
    /// Throws <see cref="AuthServiceException"/> when fbmcp-a cannot answer.
    /// </summary>
    public virtual async Task<AuthUser?> IntrospectAsync(string token, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 16 * 1024)
        {
            return null;
        }
        Introspection answer = await SendAsync<Introspection>(
            HttpMethod.Post, "internal/v1/introspect", new { token, audience = _options.Audience }, ct);
        if (!answer.Active)
        {
            return null;
        }
        return new AuthUser(
            answer.UserId ?? "",
            answer.UserName ?? answer.UserId ?? "",
            answer.Roles ?? [],
            answer.Workspaces is { Count: > 0 } ws ? ws : null)
        { ExpiresAt = answer.ExpiresAt, Client = answer.Client, SignedInAt = answer.SignedInAt };
    }

    /// <summary>
    /// The user a token belongs to, checked by fbmcp-a's own <c>/v1/me</c>. For a module whose token is for itself
    /// rather than for fbmcp-c. Throws <see cref="AuthServiceException"/> when fbmcp-a cannot answer.
    /// </summary>
    public virtual async Task<AuthUser> MeAsync(string token, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrEmpty(token);
        if (_options.ServiceUrl is null)
        {
            throw new AuthServiceException("Auth:ServiceUrl is not set: no fbmcp-a to ask.");
        }
        using var request = new HttpRequestMessage(HttpMethod.Get, "v1/me");
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException e)
        {
            throw new AuthServiceException($"fbmcp-a cannot be reached ({e.Message}).");
        }
        using (response)
        {
            if (response.StatusCode is System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden)
            {
                throw new AuthServiceException("fbmcp-a refused the token.");
            }
            string text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new AuthServiceException($"fbmcp-a answered {(int)response.StatusCode}.");
            }
            MeAnswer? answer = JsonSerializer.Deserialize<MeAnswer>(text, Json);
            return answer is null
                ? throw new AuthServiceException("fbmcp-a sent an empty answer.")
                : new AuthUser(
                    answer.UserId ?? "",
                    answer.UserName ?? answer.UserId ?? "",
                    answer.Roles ?? [],
                    answer.Workspaces is { Count: > 0 } ws ? ws : null);
        }
    }

    /// <summary>
    /// A token for <paramref name="audience"/> for the same user. Kept until shortly before it expires: whoever gets it asks
    /// whether it still counts.
    /// </summary>
    public virtual async Task<string> ExchangeAsync(string subjectToken, string audience, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrEmpty(subjectToken);
        ArgumentException.ThrowIfNullOrEmpty(audience);
        string key = "tx:" + audience + ":" + Hash(subjectToken);
        if (cache.TryGetValue(key, out string? cached) && cached is not null)
        {
            return cached;
        }
        Exchange answer = await SendAsync<Exchange>(
            HttpMethod.Post, "internal/v1/exchange", new { subjectToken, audience }, ct);
        if (answer.AccessToken is not { Length: > 0 } token)
        {
            throw new AuthServiceException("fbmcp-a answered the token exchange without an access token.");
        }
        // Refresh this long before it expires, so a call never starts with a token about to lapse.
        TimeSpan life = TimeSpan.FromSeconds(Math.Max(answer.ExpiresIn, 0)) - TimeSpan.FromSeconds(30);
        if (life > TimeSpan.Zero)
        {
            cache.Set(key, token, life);
        }
        return token;
    }

    /// <summary>The names of the users among <paramref name="userIds"/> that fbmcp-a knows. Missing ids are left out.</summary>
    public virtual async Task<IReadOnlyList<AuthUserName>> UserNamesAsync(IReadOnlyCollection<string> userIds, CancellationToken ct)
    {
        if (userIds.Count == 0)
        {
            return [];
        }
        Names answer = await SendAsync<Names>(
            HttpMethod.Post, "internal/v1/users", new { ids = userIds }, ct);
        return [.. (answer.Users ?? []).Where(u => !string.IsNullOrEmpty(u.UserId)).Select(u => new AuthUserName(u.UserId!, u.UserName ?? u.UserId!))];
    }

    /// <summary>
    /// The email address that the token's user has proved to be theirs, or null. Only the service that handles invitations may
    /// ask, and only for the user whose request it is working on.
    /// </summary>
    public virtual async Task<string?> OwnEmailAsync(string token, CancellationToken ct) =>
        (await SendAsync<OwnEmail>(HttpMethod.Post, "internal/v1/own/email", new { token }, ct)).Email;

    /// <summary>
    /// Makes the token's user a viewer when they were only invited before. Their present token does not know of it: the
    /// session needs a new one.
    /// </summary>
    public virtual async Task BecomeOwnerAsync(string token, CancellationToken ct) =>
        _ = await SendAsync<OwnRoles>(HttpMethod.Post, "internal/v1/own/become-owner", new { token }, ct);

    /// <summary>Ends one of the user's sessions everywhere. Only the gateway may ask for it.</summary>
    /// <returns>False when the user has no such session, or has it no more.</returns>
    public virtual async Task<bool> EndSessionAsync(string userId, string sessionId, CancellationToken ct) =>
        (await SendAsync<Ended>(HttpMethod.Post, "internal/v1/sessions/end", new { userId, sessionId }, ct)).Found;

    private async Task<T> SendAsync<T>(HttpMethod method, string path, object body, CancellationToken ct)
    {
        if (_options.ServiceUrl is null)
        {
            throw new AuthServiceException("Auth:ServiceUrl is not set: no fbmcp-a to ask.");
        }
        using var request = new HttpRequestMessage(method, path);
        request.Content = new StringContent(JsonSerializer.Serialize(body, Json), Encoding.UTF8, "application/json");
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException e)
        {
            throw new AuthServiceException($"fbmcp-a cannot be reached ({e.Message}).");
        }
        catch (TaskCanceledException e) when (!ct.IsCancellationRequested)
        {
            throw new AuthServiceException($"fbmcp-a did not answer in {_options.Timeout.TotalSeconds:0} s ({e.Message}).");
        }
        using (response)
        {
            string text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (response.StatusCode is System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden)
            {
                throw new AuthServiceException("fbmcp-a refused: this service may not ask that.");
            }
            if (!response.IsSuccessStatusCode)
            {
                throw new AuthServiceException($"fbmcp-a answered {(int)response.StatusCode}.");
            }
            try
            {
                T? answer = JsonSerializer.Deserialize<T>(text, Json);
                return answer ?? throw new AuthServiceException("fbmcp-a sent an empty answer.");
            }
            catch (JsonException)
            {
                throw new AuthServiceException("fbmcp-a sent something that is not JSON.");
            }
        }
    }

    private static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    private sealed record Introspection(
        [property: JsonPropertyName("active")] bool Active,
        [property: JsonPropertyName("userId")] string? UserId,
        [property: JsonPropertyName("userName")] string? UserName,
        [property: JsonPropertyName("roles")] List<string>? Roles,
        [property: JsonPropertyName("workspaces")] List<string>? Workspaces = null,
        [property: JsonPropertyName("expiresAt")] DateTimeOffset? ExpiresAt = null,
        [property: JsonPropertyName("client")] string? Client = null,
        [property: JsonPropertyName("signedInAt")] DateTimeOffset? SignedInAt = null);

    private sealed record Exchange(
        [property: JsonPropertyName("accessToken")] string? AccessToken,
        [property: JsonPropertyName("expiresIn")] int ExpiresIn);

    private sealed record MeAnswer(
        [property: JsonPropertyName("userId")] string? UserId,
        [property: JsonPropertyName("userName")] string? UserName,
        [property: JsonPropertyName("roles")] List<string>? Roles,
        [property: JsonPropertyName("workspaces")] List<string>? Workspaces = null);

    private sealed record OwnEmail([property: JsonPropertyName("email")] string? Email);

    private sealed record OwnRoles([property: JsonPropertyName("roles")] List<string>? Roles);

    private sealed record Ended([property: JsonPropertyName("found")] bool Found);

    private sealed record Names([property: JsonPropertyName("users")] List<NameEntry>? Users);

    private sealed record NameEntry(
        [property: JsonPropertyName("userId")] string? UserId,
        [property: JsonPropertyName("userName")] string? UserName);
}
