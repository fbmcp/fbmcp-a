// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;

namespace Fbmcp.Auth;

/// <summary>The auth backend (Keycloak) could not answer. The message is safe to log, never the token.</summary>
internal sealed class AuthBackendException(string message) : Exception(message);

/// <summary>The user and role calls on Keycloak's admin API.</summary>
internal interface IKeycloakAdmin
{
    /// <summary>Users whose name contains <paramref name="query"/> (all when empty), at most <paramref name="max"/>.</summary>
    Task<IReadOnlyList<AuthUserName>> SearchUsersAsync(string? query, int max, CancellationToken ct);

    /// <summary>The names of the users among <paramref name="ids"/> that exist.</summary>
    Task<IReadOnlyList<AuthUserName>> UserNamesAsync(IReadOnlyCollection<string> ids, CancellationToken ct);

    /// <summary>The email address of a user when they have proved that it is theirs, else null.</summary>
    Task<string?> VerifiedEmailAsync(string userId, CancellationToken ct);

    /// <summary>The fbmcp roles of a user. NotFound: no such user.</summary>
    Task<IReadOnlyList<string>> RolesAsync(string userId, CancellationToken ct);

    /// <summary>Replaces a user's fbmcp roles. NotFound: no such user.</summary>
    Task SetRolesAsync(string userId, IReadOnlyCollection<string> roles, CancellationToken ct);

    /// <summary>Ends a session of the user. False: the user has no such session.</summary>
    Task<bool> EndSessionAsync(string userId, string sessionId, CancellationToken ct);

    /// <summary>Keycloak clients with service accounts enabled and their fbmcp roles.</summary>
    Task<IReadOnlyList<ServiceAccountDto>> ListServiceAccountsAsync(CancellationToken ct);
}

/// <summary>
/// Keycloak's admin API, as fbmcp-a's service account: search users, and read and set the roles of the
/// <c>fbmcp-a</c> client.
/// </summary>
internal sealed class KeycloakAdminClient(KeycloakAdminApi api, IOptions<KeycloakOptions> options) : IKeycloakAdmin
{
    private string? _clientUuid;

    public async Task<IReadOnlyList<AuthUserName>> SearchUsersAsync(string? query, int max, CancellationToken ct)
    {
        string url = "users?max=" + Math.Clamp(max, 1, 100) + "&briefRepresentation=true";
        if (!string.IsNullOrWhiteSpace(query))
        {
            url += "&search=" + Uri.EscapeDataString(query.Trim());
        }
        List<UserRepresentation>? users = await api.SendAsync<List<UserRepresentation>>(HttpMethod.Get, url, null, ct).ConfigureAwait(false);
        return [.. (users ?? []).Where(u => !string.IsNullOrEmpty(u.Id)).Select(u => new AuthUserName(u.Id!, Name(u)))];
    }

    public async Task<IReadOnlyList<AuthUserName>> UserNamesAsync(IReadOnlyCollection<string> ids, CancellationToken ct)
    {
        List<AuthUserName> found = [];
        foreach (string id in ids.Where(i => !string.IsNullOrEmpty(i)).Take(200))
        {
            UserRepresentation? user = await api.TryAsync<UserRepresentation>(HttpMethod.Get, "users/" + Uri.EscapeDataString(id), ct).ConfigureAwait(false);
            if (user?.Id is { Length: > 0 } userId)
            {
                found.Add(new AuthUserName(userId, Name(user)));
            }
        }
        return found;
    }

    public async Task<string?> VerifiedEmailAsync(string userId, CancellationToken ct) =>
        await api.TryAsync<UserRepresentation>(HttpMethod.Get, "users/" + Uri.EscapeDataString(userId), ct).ConfigureAwait(false) is { EmailVerified: true, Email.Length: > 0 } user
            ? user.Email
            : null;

    public async Task<IReadOnlyList<string>> RolesAsync(string userId, CancellationToken ct)
    {
        string uuid = await ClientUuidAsync(ct).ConfigureAwait(false);
        List<RoleRepresentation>? roles = await api.SendAsync<List<RoleRepresentation>>(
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
        List<RoleRepresentation> available = await api.SendAsync<List<RoleRepresentation>>(
            HttpMethod.Get, "clients/" + uuid + "/roles", null, ct).ConfigureAwait(false) ?? [];
        List<RoleRepresentation> current = await api.SendAsync<List<RoleRepresentation>>(
            HttpMethod.Get, "users/" + Uri.EscapeDataString(userId) + "/role-mappings/clients/" + uuid, null, ct).ConfigureAwait(false) ?? [];

        List<RoleRepresentation> add = [.. roles.Select(r => available.FirstOrDefault(x => string.Equals(x.Name, r, StringComparison.Ordinal)))
            .Where(r => r is not null).Select(r => r!)];
        List<RoleRepresentation> remove = [.. current.Where(c => AuthRoles.IsKnown(c.Name) && !roles.Contains(c.Name!, StringComparer.Ordinal))];

        string path = "users/" + Uri.EscapeDataString(userId) + "/role-mappings/clients/" + uuid;
        if (add.Count > 0)
        {
            await api.SendAsync<object>(HttpMethod.Post, path, add, ct).ConfigureAwait(false);
        }
        if (remove.Count > 0)
        {
            await api.SendAsync<object>(HttpMethod.Delete, path, remove, ct).ConfigureAwait(false);
        }
    }

    public async Task<bool> EndSessionAsync(string userId, string sessionId, CancellationToken ct)
    {
        List<SessionRepresentation>? sessions = await api.TryAsync<List<SessionRepresentation>>(
            HttpMethod.Get, "users/" + Uri.EscapeDataString(userId) + "/sessions", ct).ConfigureAwait(false);
        if (sessions?.Any(s => string.Equals(s.Id, sessionId, StringComparison.Ordinal)) != true)
        {
            return false;
        }
        await api.TryAsync<object>(HttpMethod.Delete, "sessions/" + Uri.EscapeDataString(sessionId), ct).ConfigureAwait(false);
        return true;
    }

    public async Task<IReadOnlyList<ServiceAccountDto>> ListServiceAccountsAsync(CancellationToken ct)
    {
        List<ClientRepresentation>? clients = await api.SendAsync<List<ClientRepresentation>>(
            HttpMethod.Get, "clients?max=200", null, ct).ConfigureAwait(false);
        List<ServiceAccountDto> result = [];
        foreach (ClientRepresentation client in (clients ?? []).Where(c => c.ServiceAccountsEnabled && !string.IsNullOrEmpty(c.Id) && !string.IsNullOrEmpty(c.ClientId)))
        {
            UserRepresentation? saUser = await api.TryAsync<UserRepresentation>(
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
        List<ClientRepresentation>? clients = await api.SendAsync<List<ClientRepresentation>>(
            HttpMethod.Get, "clients?clientId=" + Uri.EscapeDataString(options.Value.RolesClient), null, ct).ConfigureAwait(false);
        _clientUuid = clients?.FirstOrDefault(c => c.Id is { Length: > 0 })?.Id
            ?? throw new KeycloakAdminException($"The client {options.Value.RolesClient} is missing from the realm.", HttpStatusCode.FailedDependency);
        return _clientUuid;
    }

    private static string Name(UserRepresentation user) =>
        user.Username is { Length: > 0 } name ? name : user.Id ?? "unknown";

    private sealed record UserRepresentation(
        [property: JsonPropertyName("id")] string? Id,
        [property: JsonPropertyName("username")] string? Username,
        [property: JsonPropertyName("email")] string? Email = null,
        [property: JsonPropertyName("emailVerified")] bool EmailVerified = false);

    private sealed record SessionRepresentation([property: JsonPropertyName("id")] string? Id);

    private sealed record ClientRepresentation(
        [property: JsonPropertyName("id")] string? Id,
        [property: JsonPropertyName("clientId")] string? ClientId,
        [property: JsonPropertyName("name")] string? Name = null,
        [property: JsonPropertyName("enabled")] bool Enabled = true,
        [property: JsonPropertyName("serviceAccountsEnabled")] bool ServiceAccountsEnabled = false);

    private sealed record RoleRepresentation(
        [property: JsonPropertyName("id")] string? Id,
        [property: JsonPropertyName("name")] string? Name);
}
