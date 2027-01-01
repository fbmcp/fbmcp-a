// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Data;
using Fbmcp.Auth;
using Fbmcp.Auth.Database;
using Fbmcp.Gateway.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace Fbmcp.Gateway.Sessions;

/// <summary>A session as a request needs it.</summary>
internal sealed record OpenSession(Guid Id, string UserId, string KeycloakSession, byte[] PublicKey, SessionSecret Secret, SessionTokens Tokens);

/// <summary>A session as its user sees it.</summary>
/// <param name="Current">The one that asks.</param>
internal sealed record SessionDto(Guid Id, string Browser, DateTimeOffset SignedInAt, DateTimeOffset LastSeenAt, bool Current);

/// <summary>The sessions of all users. Every copy of the gateway uses the same ones.</summary>
internal sealed class SessionStore(IServiceScopeFactory scopes, KeycloakClient keycloak, AuthApiClient auth, TimeProvider time)
{
    // A token that is about to end is renewed first, so that no service gets one that ends on the way.
    private static readonly TimeSpan Margin = TimeSpan.FromSeconds(30);

    // Not every request writes the time of the last use.
    private static readonly TimeSpan SeenEvery = TimeSpan.FromMinutes(1);

    /// <summary>The session of a cookie; null when there is none, or none any more.</summary>
    public async Task<OpenSession?> FindAsync(string? cookie, CancellationToken ct)
    {
        if (!SessionSecret.TryRead(cookie, out SessionSecret? secret))
        {
            return null;
        }
        byte[] hash = secret.Hash;
        DateTimeOffset now = time.GetUtcNow();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        GatewayDbContext db = scope.ServiceProvider.GetRequiredService<GatewayDbContext>();
        var found = await db.Sessions.Where(s => s.SecretHash == hash && s.EndsAt > now)
            .Select(s => new { s.Id, s.UserId, s.KeycloakSession, s.PublicKey, s.Tokens, s.LastSeenAt }).SingleOrDefaultAsync(ct).ConfigureAwait(false);
        if (found is null)
        {
            return null;
        }
        if (now - found.LastSeenAt > SeenEvery)
        {
            await db.Sessions.Where(s => s.Id == found.Id).ExecuteUpdateAsync(s => s.SetProperty(x => x.LastSeenAt, now), ct).ConfigureAwait(false);
        }
        return new OpenSession(found.Id, found.UserId, found.KeycloakSession, found.PublicKey, secret, secret.Open(found.Tokens, found.Id));
    }

    /// <summary>Takes a request's number; false when it was used before, at any copy of the gateway.</summary>
    public async Task<bool> TakeNumberAsync(Guid session, string number, DateTimeOffset endsAt, CancellationToken ct)
    {
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        GatewayDbContext db = scope.ServiceProvider.GetRequiredService<GatewayDbContext>();
        return await db.Database.ExecuteSqlAsync(
            $"INSERT INTO used_numbers (session_id, number, ends_at) VALUES ({session}, {number}, {endsAt}) ON CONFLICT DO NOTHING", ct).ConfigureAwait(false) == 1;
    }

    /// <summary>Starts a session for whoever has just signed in, in place of an earlier one of the same browser.</summary>
    public async Task<SessionSecret> CreateAsync(SignedIn who, Granted granted, byte[] publicKey, string browser, CancellationToken ct)
    {
        SessionSecret secret = SessionSecret.New();
        DateTimeOffset now = time.GetUtcNow();
        var id = Guid.NewGuid();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        GatewayDbContext db = scope.ServiceProvider.GetRequiredService<GatewayDbContext>();
        await db.Sessions.Where(s => s.KeycloakSession == who.KeycloakSession).ExecuteDeleteAsync(ct).ConfigureAwait(false);
        db.Sessions.Add(new Session
        {
            Id = id,
            SecretHash = secret.Hash,
            UserId = who.UserId,
            KeycloakSession = who.KeycloakSession,
            PublicKey = publicKey,
            Tokens = secret.Seal(granted.Tokens, id),
            Browser = browser,
            CreatedAt = now,
            LastSeenAt = now,
            EndsAt = granted.EndsAt,
        });
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        return secret;
    }

    /// <summary>The session's token for fbmcp-a, renewed when it is about to end; null when Keycloak has ended the session.</summary>
    public async Task<string?> TokenAsync(OpenSession session, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        return Lasts(session.Tokens) ? session.Tokens.Access : await RenewAsync(session).ConfigureAwait(false);
    }

    /// <summary>Gets new tokens although the present ones still last: the user's rights have just changed. False: the session has ended.</summary>
    public async Task<bool> RefreshAsync(OpenSession session, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        return await RenewAsync(session, always: true).ConfigureAwait(false) is not null;
    }

    /// <summary>
    /// Whether the user may still be here: Keycloak has neither ended the session nor disabled the user. A session that it
    /// ended is ended here too.
    /// </summary>
    public async Task<bool> CountsAsync(OpenSession session, CancellationToken ct)
    {
        if (await TokenAsync(session, ct).ConfigureAwait(false) is not { } token)
        {
            return false;
        }
        if (await auth.IntrospectAsync(token, ct).ConfigureAwait(false) is not null)
        {
            return true;
        }
        await ForgetAsync(session.Id, ct).ConfigureAwait(false);
        return false;
    }

    public async Task<IReadOnlyList<SessionDto>> ListAsync(OpenSession session, CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow();
        await using AsyncServiceScope scope = UserScope(session.UserId);
        return await scope.ServiceProvider.GetRequiredService<GatewayDbContext>().Sessions.Where(s => s.EndsAt > now)
            .OrderByDescending(s => s.LastSeenAt).ThenBy(s => s.Id)
            .Select(s => new SessionDto(s.Id, s.Browser, s.CreatedAt, s.LastSeenAt, s.Id == session.Id)).ToListAsync(ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Ends one of the user's sessions, at Keycloak first: if that fails, the session stays and the user can try again. Its
    /// tokens then count nowhere, whoever has them.
    /// </summary>
    /// <returns>False when the user has no such session.</returns>
    public async Task<bool> EndAsync(string userId, Guid id, CancellationToken ct)
    {
        await using AsyncServiceScope scope = UserScope(userId);
        GatewayDbContext db = scope.ServiceProvider.GetRequiredService<GatewayDbContext>();
        string? keycloakSession = await db.Sessions.Where(s => s.Id == id).Select(s => s.KeycloakSession).SingleOrDefaultAsync(ct).ConfigureAwait(false);
        if (keycloakSession is null)
        {
            return false;
        }
        await auth.EndSessionAsync(userId, keycloakSession, ct).ConfigureAwait(false);
        await db.Sessions.Where(s => s.Id == id).ExecuteDeleteAsync(CancellationToken.None).ConfigureAwait(false);
        return true;
    }

    private bool Lasts(SessionTokens tokens) => tokens.AccessEndsAt - time.GetUtcNow() > Margin;

    // Keycloak takes a refresh token once. So one request renews it, the others wait for the row and find the new one, and
    // a browser that goes away in the middle does not stop it.
    private async Task<string?> RenewAsync(OpenSession session, bool always = false)
    {
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        GatewayDbContext db = scope.ServiceProvider.GetRequiredService<GatewayDbContext>();
        await using IDbContextTransaction tx = await db.Database.BeginTransactionAsync(IsolationLevel.ReadCommitted, CancellationToken.None).ConfigureAwait(false);
        Session? row = await db.Sessions.FromSql($"SELECT * FROM sessions WHERE id = {session.Id} FOR UPDATE").SingleOrDefaultAsync(CancellationToken.None).ConfigureAwait(false);
        if (row is null)
        {
            return null;
        }
        SessionTokens tokens = session.Secret.Open(row.Tokens, session.Id);
        // Another request may have renewed them since this one began.
        if (!Lasts(tokens) || (always && tokens.Access == session.Tokens.Access))
        {
            Granted? granted = await keycloak.RefreshAsync(tokens.Refresh, CancellationToken.None).ConfigureAwait(false);
            if (granted is null)
            {
                db.Sessions.Remove(row);
            }
            else
            {
                tokens = granted.Tokens;
                row.Tokens = session.Secret.Seal(tokens, session.Id);
                row.EndsAt = granted.EndsAt;
            }
            await db.SaveChangesAsync(CancellationToken.None).ConfigureAwait(false);
            await tx.CommitAsync(CancellationToken.None).ConfigureAwait(false);
            return granted is null ? null : tokens.Access;
        }
        return tokens.Access;
    }

    private async Task ForgetAsync(Guid id, CancellationToken ct)
    {
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        await scope.ServiceProvider.GetRequiredService<GatewayDbContext>().Sessions.Where(s => s.Id == id).ExecuteDeleteAsync(ct).ConfigureAwait(false);
    }

    private AsyncServiceScope UserScope(string userId)
    {
        AsyncServiceScope scope = scopes.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<DatabaseSession>().ActAs(userId);
        return scope;
    }
}
