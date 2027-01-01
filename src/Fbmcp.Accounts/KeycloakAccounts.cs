// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Runtime.CompilerServices;
using System.Text.Json;
using Fbmcp.Auth;

namespace Fbmcp.Accounts;

/// <summary>An account as this service needs it.</summary>
/// <param name="HasPassword">Without one the user has never finished signing up.</param>
/// <param name="HasFactor">An authenticator app or a passkey.</param>
/// <param name="IsAdmin">Somebody with access to the server helps them, and not this service.</param>
internal sealed record Account(string UserId, string Email, bool HasPassword, bool HasFactor, bool IsAdmin = false, bool IsStaff = false);

/// <summary>Accounts at Keycloak, through fbmcp-a. This service has no key to Keycloak of its own.</summary>
internal interface IAccounts
{
    /// <summary>Null: nobody has this email address.</summary>
    Task<Account?> FindAsync(string email, CancellationToken ct);

    /// <summary>Null: there is no such user, or no more.</summary>
    Task<Account?> ReadAsync(string userId, CancellationToken ct);

    /// <summary>Makes an account that nobody can use until the link in the email has been followed to its end, and sends that email.</summary>
    /// <param name="invited">It is for helping others, so it gets the weakest role.</param>
    Task<string> CreateAsync(string email, string factor, bool invited, CancellationToken ct);

    /// <summary>Removes an account that was never finished. False: it is finished, and stays.</summary>
    Task<bool> RemoveUnfinishedAsync(string userId, CancellationToken ct);

    /// <summary>Lets nobody sign in with it any more and ends all its sessions. False: it belongs to staff.</summary>
    Task<bool> CloseAsync(string userId, CancellationToken ct);

    /// <summary>Removes an account that was closed before. False: it is open, or belongs to staff.</summary>
    Task<bool> RemoveClosedAsync(string userId, CancellationToken ct);

    /// <summary>Removes the second factor, ends all sessions, and sends the link with which the user sets up a new one. False: not for this user.</summary>
    Task<bool> ResetFactorAsync(string userId, CancellationToken ct);

    /// <summary>What the log of the sign-ins has about the user, the newest first.</summary>
    IAsyncEnumerable<AccountEvent> EventsAsync(string userId, CancellationToken ct);
}

/// <summary>An entry of the log: what was tried, with which name, from which internet address, and why it failed.</summary>
internal sealed record AccountEvent(DateTimeOffset At, string What, string? Name, string? Address, string? Error);

internal sealed class KeycloakAccounts(HttpClient http) : IAccounts
{
    public Task<Account?> FindAsync(string email, CancellationToken ct) => AskAsync<Account?>("find", new { email }, ct);

    public Task<Account?> ReadAsync(string userId, CancellationToken ct) => AskAsync<Account?>("read", new { userId }, ct);

    public async Task<string> CreateAsync(string email, string factor, bool invited, CancellationToken ct) =>
        (await AskAsync<Created>("create", new { email, factor, invited }, ct).ConfigureAwait(false))?.UserId ?? throw new AuthServiceException("fbmcp-a made no account.");

    public async Task<bool> RemoveUnfinishedAsync(string userId, CancellationToken ct) =>
        (await AskAsync<Changed>("remove-unfinished", new { userId }, ct).ConfigureAwait(false))?.Done == true;

    public async Task<bool> CloseAsync(string userId, CancellationToken ct) =>
        (await AskAsync<Changed>("close", new { userId }, ct).ConfigureAwait(false))?.Done == true;

    public async Task<bool> RemoveClosedAsync(string userId, CancellationToken ct) =>
        (await AskAsync<Changed>("remove-closed", new { userId }, ct).ConfigureAwait(false))?.Done == true;

    public async Task<bool> ResetFactorAsync(string userId, CancellationToken ct) =>
        (await AskAsync<Changed>("reset-factor", new { userId }, ct).ConfigureAwait(false))?.Done == true;

    public async IAsyncEnumerable<AccountEvent> EventsAsync(string userId, [EnumeratorCancellation] CancellationToken ct)
    {
        int skip = 0;
        while (await AskAsync<List<AccountEvent>>("events", new { userId, skip }, ct).ConfigureAwait(false) is { Count: > 0 } some)
        {
            foreach (AccountEvent e in some)
            {
                yield return e;
            }
            skip += some.Count;
        }
    }

    private async Task<T?> AskAsync<T>(string what, object body, CancellationToken ct)
    {
        try
        {
            using HttpResponseMessage response = await http.PostAsJsonAsync("internal/v1/accounts/" + what, body, ct).ConfigureAwait(false);
            return response.StatusCode switch
            {
                HttpStatusCode.NoContent or HttpStatusCode.NotFound => default,
                HttpStatusCode.OK => await response.Content.ReadFromJsonAsync<T>(ct).ConfigureAwait(false),
                _ => throw new AuthServiceException($"fbmcp-a answered {(int)response.StatusCode} to {what}."),
            };
        }
        catch (Exception e) when (e is HttpRequestException or JsonException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            throw new AuthServiceException($"fbmcp-a did not answer to {what} ({e.Message}).");
        }
    }

    private sealed record Created(string? UserId);

    private sealed record Changed(bool Done);
}
