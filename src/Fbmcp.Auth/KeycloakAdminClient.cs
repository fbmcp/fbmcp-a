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

/// <summary>The auth backend (Keycloak) could not answer. The message is safe to log, never the token.</summary>
internal sealed class AuthBackendException(string message) : Exception(message);

/// <summary>Keycloak refused an admin call: the reason is safe to log, never the token.</summary>
internal sealed class KeycloakAdminException(string message, HttpStatusCode status) : Exception(message)
{
    public HttpStatusCode Status { get; } = status;
}

/// <summary>The user and role calls on Keycloak's admin API (docs/architecture.md).</summary>
internal interface IKeycloakAdmin
{
    /// <summary>Users whose name contains <paramref name="query"/> (all when empty), at most <paramref name="max"/>.</summary>
    Task<IReadOnlyList<AuthUserName>> SearchUsersAsync(string? query, int max, CancellationToken ct);

    /// <summary>The names of the users among <paramref name="ids"/> that exist.</summary>
    Task<IReadOnlyList<AuthUserName>> UserNamesAsync(IReadOnlyCollection<string> ids, CancellationToken ct);

    /// <summary>The fbmcp roles of a user. NotFound: no such user.</summary>
    Task<IReadOnlyList<string>> RolesAsync(string userId, CancellationToken ct);

    /// <summary>Replaces a user's fbmcp roles. NotFound: no such user.</summary>
    Task SetRolesAsync(string userId, IReadOnlyCollection<string> roles, CancellationToken ct);

    /// <summary>Keycloak clients with service accounts enabled and their fbmcp roles.</summary>
    Task<IReadOnlyList<ServiceAccountDto>> ListServiceAccountsAsync(CancellationToken ct);
}

/// <summary>
/// Keycloak's admin API, as fbmcp-a's service account: search users, and read and set the roles of the
/// <c>fbmcp-a</c> client. The service account signs in with the client credentials grant.
/// </summary>
internal sealed class KeycloakAdminClient : IKeycloakAdmin
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly HttpClient _http;
    private readonly KeycloakOptions _options;
    private readonly IMemoryCache _cache;
    private string? _clientUuid;

    public KeycloakAdminClient(HttpClient http, IOptions<KeycloakOptions> options, IMemoryCache cache)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(options);
        _http = http;
        _options = options.Value;
        _cache = cache;
    }

    public async Task<IReadOnlyList<AuthUserName>> SearchUsersAsync(string? query, int max, CancellationToken ct)
    {
        string url = "users?max=" + Math.Clamp(max, 1, 100) + "&briefRepresentation=true";
        if (!string.IsNullOrWhiteSpace(query))
        {
            url += "&search=" + Uri.EscapeDataString(query.Trim());
        }
        List<UserRepresentation>? users = await SendAsync<List<UserRepresentation>>(HttpMethod.Get, url, null, ct).ConfigureAwait(false);
        return [.. (users ?? []).Where(u => !string.IsNullOrEmpty(u.Id)).Select(u => new AuthUserName(u.Id!, Name(u)))];
    }

    public async Task<IReadOnlyList<AuthUserName>> UserNamesAsync(IReadOnlyCollection<string> ids, CancellationToken ct)
    {
        List<AuthUserName> found = [];
        foreach (string id in ids.Where(i => !string.IsNullOrEmpty(i)).Take(200))
        {
            UserRepresentation? user = await TryAsync<UserRepresentation>(HttpMethod.Get, "users/" + Uri.EscapeDataString(id), ct).ConfigureAwait(false);
            if (user?.Id is { Length: > 0 } userId)
            {
                found.Add(new AuthUserName(userId, Name(user)));
            }
        }
        return found;
    }

    public async Task<IReadOnlyList<string>> RolesAsync(string userId, CancellationToken ct)
    {
        string uuid = await ClientUuidAsync(ct).ConfigureAwait(false);
        List<RoleRepresentation>? roles = await SendAsync<List<RoleRepresentation>>(
            HttpMethod.Get, "users/" + Uri.EscapeDataString(userId) + "/role-mappings/clients/" + uuid, null, ct).ConfigureAwait(false);
        return AuthRoles.All.Where(r => (roles ?? []).Any(x => string.Equals(x.Name, r, StringComparison.Ordinal))).ToList();
    }

    public async Task SetRolesAsync(string userId, IReadOnlyCollection<string> roles, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(roles);
        foreach (string role in roles)
        {
            if (!AuthRoles.IsKnown(role))
            {
                throw new KeycloakAdminException($"'{role}' is not one of {string.Join(", ", AuthRoles.All)}.", HttpStatusCode.BadRequest);
            }
        }
        string uuid = await ClientUuidAsync(ct).ConfigureAwait(false);
        List<RoleRepresentation> available = await SendAsync<List<RoleRepresentation>>(
            HttpMethod.Get, "clients/" + uuid + "/roles", null, ct).ConfigureAwait(false) ?? [];
        List<RoleRepresentation> current = await SendAsync<List<RoleRepresentation>>(
            HttpMethod.Get, "users/" + Uri.EscapeDataString(userId) + "/role-mappings/clients/" + uuid, null, ct).ConfigureAwait(false) ?? [];

        List<RoleRepresentation> add = [.. roles.Select(r => available.FirstOrDefault(x => string.Equals(x.Name, r, StringComparison.Ordinal)))
            .Where(r => r is not null).Select(r => r!)];
        List<RoleRepresentation> remove = [.. current.Where(c => AuthRoles.IsKnown(c.Name) && !roles.Contains(c.Name!, StringComparer.Ordinal))];

        string path = "users/" + Uri.EscapeDataString(userId) + "/role-mappings/clients/" + uuid;
        if (add.Count > 0)
        {
            await SendAsync<object>(HttpMethod.Post, path, add, ct).ConfigureAwait(false);
        }
        if (remove.Count > 0)
        {
            await SendAsync<object>(HttpMethod.Delete, path, remove, ct).ConfigureAwait(false);
        }
    }

    public async Task<IReadOnlyList<ServiceAccountDto>> ListServiceAccountsAsync(CancellationToken ct)
    {
        List<ClientRepresentation>? clients = await SendAsync<List<ClientRepresentation>>(
            HttpMethod.Get, "clients?max=200", null, ct).ConfigureAwait(false);
        List<ServiceAccountDto> result = [];
        foreach (ClientRepresentation client in (clients ?? []).Where(c => c.ServiceAccountsEnabled && !string.IsNullOrEmpty(c.Id) && !string.IsNullOrEmpty(c.ClientId)))
        {
            UserRepresentation? saUser = await TryAsync<UserRepresentation>(
                HttpMethod.Get, "clients/" + Uri.EscapeDataString(client.Id!) + "/service-account-user", ct).ConfigureAwait(false);
            IReadOnlyList<string> roles = saUser?.Id is { Length: > 0 } uid
                ? await RolesAsync(uid, ct).ConfigureAwait(false)
                : [];
            result.Add(new ServiceAccountDto(client.ClientId!, client.Name, client.Enabled, saUser?.Id, roles));
        }
        return [.. result.OrderBy(r => r.ClientId, StringComparer.Ordinal)];
    }

    /// <summary>The id Keycloak gives the <c>fbmcp-a</c> client; roles are mapped by it.</summary>
    private async Task<string> ClientUuidAsync(CancellationToken ct)
    {
        if (_clientUuid is { Length: > 0 } known)
        {
            return known;
        }
        // Two first calls can both fetch it; they find the same id, so no lock is needed.
        List<ClientRepresentation>? clients = await SendAsync<List<ClientRepresentation>>(
            HttpMethod.Get, "clients?clientId=" + Uri.EscapeDataString(_options.RolesClient), null, ct).ConfigureAwait(false);
        _clientUuid = clients?.FirstOrDefault(c => c.Id is { Length: > 0 })?.Id
            ?? throw new KeycloakAdminException($"The client {_options.RolesClient} is missing from the realm.", HttpStatusCode.FailedDependency);
        return _clientUuid;
    }

    private static string Name(UserRepresentation user) =>
        user.Username is { Length: > 0 } name ? name : user.Id ?? "unknown";

    private async Task<T?> TryAsync<T>(HttpMethod method, string path, CancellationToken ct)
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

    private async Task<T?> SendAsync<T>(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        using var attempt = new HttpRequestMessage(method, path);
        attempt.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await ServiceTokenAsync(ct).ConfigureAwait(false));
        if (body is not null)
        {
            attempt.Content = JsonContent.Create(body, options: Json);
        }
        using HttpResponseMessage response = await _http.SendAsync(attempt, ct).ConfigureAwait(false);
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
        if (_cache.TryGetValue(key, out string? cached) && cached is not null)
        {
            return cached;
        }
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = _options.ClientId,
            ["client_secret"] = _options.ClientSecret,
        });
        using HttpResponseMessage response = await _http.PostAsync(_options.ResolvedTokenEndpoint(), content, ct).ConfigureAwait(false);
        string body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new KeycloakAdminException($"Keycloak refused the service account of {_options.ClientId} ({(int)response.StatusCode}).", response.StatusCode);
        }
        TokenResponse? token = JsonSerializer.Deserialize<TokenResponse>(body, Json);
        if (token?.AccessToken is not { Length: > 0 } accessToken)
        {
            throw new KeycloakAdminException("Keycloak answered the service-account sign-in without an access token.", HttpStatusCode.BadGateway);
        }
        TimeSpan life = TimeSpan.FromSeconds(Math.Max(token.ExpiresIn, 0)) - TimeSpan.FromSeconds(30);
        if (life > TimeSpan.Zero)
        {
            _cache.Set(key, accessToken, life);
        }
        return accessToken;
    }

    private sealed record UserRepresentation(
        [property: JsonPropertyName("id")] string? Id,
        [property: JsonPropertyName("username")] string? Username);

    private sealed record ClientRepresentation(
        [property: JsonPropertyName("id")] string? Id,
        [property: JsonPropertyName("clientId")] string? ClientId,
        [property: JsonPropertyName("name")] string? Name = null,
        [property: JsonPropertyName("enabled")] bool Enabled = true,
        [property: JsonPropertyName("serviceAccountsEnabled")] bool ServiceAccountsEnabled = false);

    private sealed record RoleRepresentation(
        [property: JsonPropertyName("id")] string? Id,
        [property: JsonPropertyName("name")] string? Name);

    private sealed record TokenResponse(
        [property: JsonPropertyName("access_token")] string? AccessToken,
        [property: JsonPropertyName("expires_in")] int ExpiresIn);
}
