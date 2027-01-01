// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;

namespace Fbmcp.Auth;

/// <summary>An account as the sign-up sees it.</summary>
/// <param name="HasPassword">The password is the last step of a sign-up: without one it was never finished.</param>
/// <param name="HasFactor">An authenticator app or a passkey.</param>
/// <param name="IsAdmin">Only somebody with access to the server helps an admin who lost the second factor.</param>
internal sealed record AccountDto(string UserId, string Email, bool HasPassword, bool HasFactor, bool IsAdmin, bool IsStaff);

/// <summary>An entry of Keycloak's log about a user.</summary>
/// <param name="Name">What was entered as the user's name.</param>
/// <param name="Address">The internet address it came from.</param>
/// <param name="Error">Why it failed; null: it did not.</param>
internal sealed record AccountEventDto(DateTimeOffset At, string What, string? Name, string? Address, string? Error);

/// <summary>Accounts of people who sign up by themselves, and lost second factors.</summary>
internal interface IKeycloakAccounts
{
    /// <summary>Null: nobody signs in with this address.</summary>
    Task<AccountDto?> FindAsync(string email, CancellationToken ct);

    Task<AccountDto?> ReadAsync(string userId, CancellationToken ct);

    /// <summary>Makes an account without a password, which nobody can sign in with, and sends the link that finishes it.</summary>
    /// <param name="invited">It is for helping others, so it gets the weakest role.</param>
    Task<string> CreateAsync(string email, bool passkey, bool invited, CancellationToken ct);

    /// <summary>False: the account has a password, so it belongs to somebody, or it is an admin's.</summary>
    Task<bool> RemoveUnfinishedAsync(string userId, CancellationToken ct);

    /// <summary>Lets nobody sign in with the account any more and ends all its sessions. False: it belongs to staff.</summary>
    Task<bool> CloseAsync(string userId, CancellationToken ct);

    /// <summary>Removes an account that was closed before. False: it is open, or belongs to staff.</summary>
    Task<bool> RemoveClosedAsync(string userId, CancellationToken ct);

    /// <summary>Removes second factor and recovery codes, ends all sessions, and sends the link to set up new ones. False: not for this user.</summary>
    Task<bool> ResetFactorAsync(string userId, CancellationToken ct);

    /// <summary>What the log of the sign-ins has about the user, the newest first, without the first <paramref name="skip"/>.</summary>
    /// <returns>At most <see cref="KeycloakAccounts.EventsAtOnce"/>; fewer: these were the last.</returns>
    Task<IReadOnlyList<AccountEventDto>> EventsAsync(string userId, int skip, CancellationToken ct);
}

internal sealed class KeycloakAccounts(KeycloakAdminApi api, IKeycloakAdmin admin, IOptions<KeycloakOptions> options) : IKeycloakAccounts
{
    private const string App = "CONFIGURE_TOTP", Passkey = "webauthn-register", Codes = "CONFIGURE_RECOVERY_AUTHN_CODES", Password = "UPDATE_PASSWORD", EmailConfirmed = "VERIFY_EMAIL";

    internal const int EventsAtOnce = 500;

    /// <summary>As the texts of the emails say.</summary>
    private static readonly TimeSpan LinkLasts = TimeSpan.FromHours(24);

    private static readonly string[] Factors = ["otp", "webauthn", "webauthn-passwordless"];

    public async Task<AccountDto?> FindAsync(string email, CancellationToken ct)
    {
        string address = Uri.EscapeDataString(email);
        // An account that an admin made can have the address as its name only.
        User? user = await FirstAsync("users?exact=true&email=" + address, ct).ConfigureAwait(false) ?? await FirstAsync("users?exact=true&username=" + address, ct).ConfigureAwait(false);
        return user is null ? null : await DescribeAsync(user, ct).ConfigureAwait(false);
    }

    public async Task<AccountDto?> ReadAsync(string userId, CancellationToken ct) =>
        await api.TryAsync<User>(HttpMethod.Get, Path(userId), ct).ConfigureAwait(false) is { } user ? await DescribeAsync(user, ct).ConfigureAwait(false) : null;

    public async Task<string> CreateAsync(string email, bool passkey, bool invited, CancellationToken ct)
    {
        string[] steps = [passkey ? Passkey : App, Codes, Password];
        await api.SendAsync<object>(HttpMethod.Post, "users", new { username = email, email, enabled = true, emailVerified = false, requiredActions = steps }, ct).ConfigureAwait(false);
        string id = (await FirstAsync("users?exact=true&username=" + Uri.EscapeDataString(email), ct).ConfigureAwait(false))?.Id
            ?? throw new KeycloakAdminException("Keycloak does not find the account it has just made.", HttpStatusCode.BadGateway);
        await admin.SetRolesAsync(id, [invited ? AuthRoles.Member : AuthRoles.Viewer], ct).ConfigureAwait(false);
        await SendLinkAsync(id, steps, ct).ConfigureAwait(false);
        return id;
    }

    public async Task<bool> RemoveUnfinishedAsync(string userId, CancellationToken ct)
    {
        if (await ReadAsync(userId, ct).ConfigureAwait(false) is not { } account)
        {
            return true;
        }
        if (account.HasPassword || account.IsAdmin)
        {
            return false;
        }
        await api.TryAsync<object>(HttpMethod.Delete, Path(userId), ct).ConfigureAwait(false);
        return true;
    }

    public async Task<bool> CloseAsync(string userId, CancellationToken ct)
    {
        if (await ReadAsync(userId, ct).ConfigureAwait(false) is not { } account)
        {
            return true;
        }
        if (account.IsStaff)
        {
            return false;
        }
        await api.SendAsync<object>(HttpMethod.Put, Path(userId), new { enabled = false }, ct).ConfigureAwait(false);
        await api.SendAsync<object>(HttpMethod.Post, Path(userId) + "/logout", null, ct).ConfigureAwait(false);
        return true;
    }

    public async Task<bool> RemoveClosedAsync(string userId, CancellationToken ct)
    {
        if (await api.TryAsync<User>(HttpMethod.Get, Path(userId), ct).ConfigureAwait(false) is not { } user)
        {
            return true;
        }
        if (user.Enabled || (await DescribeAsync(user, ct).ConfigureAwait(false)).IsStaff)
        {
            return false;
        }
        await api.TryAsync<object>(HttpMethod.Delete, Path(userId), ct).ConfigureAwait(false);
        return true;
    }

    public async Task<bool> ResetFactorAsync(string userId, CancellationToken ct)
    {
        if (await ReadAsync(userId, ct).ConfigureAwait(false) is not { HasPassword: true, IsAdmin: false })
        {
            return false;
        }
        foreach (Credential credential in await CredentialsAsync(userId, ct).ConfigureAwait(false))
        {
            if (credential.Type != "password")
            {
                await api.TryAsync<object>(HttpMethod.Delete, Path(userId) + "/credentials/" + Uri.EscapeDataString(credential.Id), ct).ConfigureAwait(false);
            }
        }
        await api.SendAsync<object>(HttpMethod.Post, Path(userId) + "/logout", null, ct).ConfigureAwait(false);
        // Every phone can run an authenticator app. Whoever prefers a passkey adds one afterwards.
        await SendLinkAsync(userId, [App, Codes], ct).ConfigureAwait(false);
        return true;
    }

    public async Task<IReadOnlyList<AccountEventDto>> EventsAsync(string userId, int skip, CancellationToken ct) =>
        [.. (await api.SendAsync<List<Event>>(HttpMethod.Get, $"events?user={Uri.EscapeDataString(userId)}&first={skip}&max={EventsAtOnce}", null, ct).ConfigureAwait(false) ?? [])
            .Select(e => new AccountEventDto(DateTimeOffset.FromUnixTimeMilliseconds(e.Time), e.Type ?? "", e.Details?.GetValueOrDefault("username"), e.IpAddress, e.Error))];

    // Whoever opens the link has the mailbox. Keycloak notes the address as confirmed only when that is one of the steps,
    // and then asks nothing for it. The client is the portal, so the last page leads there.
    private async Task SendLinkAsync(string userId, string[] steps, CancellationToken ct) =>
        await api.SendAsync<object>(HttpMethod.Put, $"{Path(userId)}/execute-actions-email?client_id={Uri.EscapeDataString(options.Value.PortalClient)}&lifespan={(int)LinkLasts.TotalSeconds}", new[] { EmailConfirmed }.Concat(steps), ct).ConfigureAwait(false);

    private async Task<AccountDto> DescribeAsync(User user, CancellationToken ct)
    {
        List<Credential> credentials = await CredentialsAsync(user.Id, ct).ConfigureAwait(false);
        IReadOnlyList<string> roles = await admin.RolesAsync(user.Id, ct).ConfigureAwait(false);
        return new AccountDto(user.Id, user.Email ?? "", credentials.Exists(c => c.Type == "password"), credentials.Exists(c => Factors.Contains(c.Type, StringComparer.Ordinal)), roles.Contains(AuthRoles.Admin, StringComparer.Ordinal),
            roles.Contains(AuthRoles.Admin, StringComparer.Ordinal) || roles.Contains(AuthRoles.Operator, StringComparer.Ordinal));
    }

    private async Task<List<Credential>> CredentialsAsync(string userId, CancellationToken ct) =>
        await api.TryAsync<List<Credential>>(HttpMethod.Get, Path(userId) + "/credentials", ct).ConfigureAwait(false) ?? [];

    private async Task<User?> FirstAsync(string path, CancellationToken ct) => (await api.SendAsync<List<User>>(HttpMethod.Get, path, null, ct).ConfigureAwait(false))?.FirstOrDefault();

    private static string Path(string userId) => "users/" + Uri.EscapeDataString(userId);

    private sealed record User([property: JsonPropertyName("id")] string Id, [property: JsonPropertyName("email")] string? Email = null, [property: JsonPropertyName("enabled")] bool Enabled = true);

    private sealed record Event(
        [property: JsonPropertyName("time")] long Time, [property: JsonPropertyName("type")] string? Type, [property: JsonPropertyName("ipAddress")] string? IpAddress,
        [property: JsonPropertyName("error")] string? Error, [property: JsonPropertyName("details")] Dictionary<string, string>? Details);

    private sealed record Credential([property: JsonPropertyName("id")] string Id, [property: JsonPropertyName("type")] string Type);
}
