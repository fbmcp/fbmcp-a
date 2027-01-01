// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;
using Fbmcp.Auth.Database;
using Fbmcp.Gateway.Data;
using Microsoft.EntityFrameworkCore;

namespace Fbmcp.Gateway.Sessions;

/// <summary>
/// The sign-in, from the portal to Keycloak and back. The browser gives the key of its session before it leaves; there is no
/// other moment at which a session gets a key, so a copied cookie cannot bring one of its own.
/// </summary>
internal sealed class SignIns(IServiceScopeFactory scopes, KeycloakClient keycloak, SessionStore sessions, GatewayOptions options, TimeProvider time)
{
    public static readonly TimeSpan Lasts = TimeSpan.FromMinutes(10);

    /// <summary>Remembers the browser's key until it comes back.</summary>
    public async Task<(SessionSecret Secret, string Address)> StartAsync(byte[] publicKey, string returnTo, bool again, CancellationToken ct)
    {
        SessionSecret secret = SessionSecret.New();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        GatewayDbContext db = scope.ServiceProvider.GetRequiredService<GatewayDbContext>();
        db.SignInAttempts.Add(new SignInAttempt { SecretHash = secret.Hash, PublicKey = publicKey, ReturnTo = returnTo, EndsAt = time.GetUtcNow() + Lasts });
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        return (secret, keycloak.SignInAddress(secret, again));
    }

    /// <summary>
    /// Finishes a sign-in, once. Null unless this browser began it, Keycloak answered it, and the code is good.
    /// </summary>
    public async Task<(SessionSecret Secret, string ReturnTo)?> FinishAsync(
        string? cookie, string? state, string? issuer, string? code, string browser, CancellationToken ct)
    {
        if (!SessionSecret.TryRead(cookie, out SessionSecret? secret) || await TakeAsync(secret, ct).ConfigureAwait(false) is not { } attempt)
        {
            return null;
        }
        if (string.IsNullOrEmpty(code) || !Same(state, secret.Derive("state")) || !Same(issuer, options.Authority)
            || await keycloak.RedeemAsync(code, secret, ct).ConfigureAwait(false) is not { } granted
            || await keycloak.ReadAsync(granted.IdToken, secret, ct).ConfigureAwait(false) is not { } who)
        {
            return null;
        }
        return (await sessions.CreateAsync(who, granted, attempt.PublicKey, browser, ct).ConfigureAwait(false), attempt.ReturnTo);
    }

    /// <summary>The key as the browser sends it; null unless it is a public key of the one kind that is used.</summary>
    public static byte[]? ReadPublicKey(string? text)
    {
        byte[] key = new byte[91];
        if (text is null || !Convert.TryFromBase64String(text, key, out int length) || length != key.Length)
        {
            return null;
        }
        try
        {
            using var parsed = ECDsa.Create();
            parsed.ImportSubjectPublicKeyInfo(key, out int read);
            return read == length && parsed.ExportParameters(false).Curve.Oid.Value == ECCurve.NamedCurves.nistP256.Oid.Value ? key : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    /// <summary>A page of the portal, or its start page when it is anything else.</summary>
    public string PageOf(string? returnTo) =>
        returnTo is { Length: > 0 and <= 2000 } && returnTo[0] == '/' && !returnTo.StartsWith(Paths.Root, StringComparison.OrdinalIgnoreCase)
        && !returnTo.AsSpan().ContainsAnyInRange('\0', ' ') && !returnTo.Contains('\\', StringComparison.Ordinal)
        && Uri.TryCreate(options.Portal, returnTo, out Uri? page) && page.GetLeftPart(UriPartial.Authority) == options.Origin
            ? page.PathAndQuery + page.Fragment
            : "/";

    private async Task<SignInAttempt?> TakeAsync(SessionSecret secret, CancellationToken ct)
    {
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        GatewayDbContext db = scope.ServiceProvider.GetRequiredService<GatewayDbContext>();
        byte[] hash = secret.Hash;
        SignInAttempt? attempt = await db.SignInAttempts.AsNoTracking().SingleOrDefaultAsync(a => a.SecretHash == hash, ct).ConfigureAwait(false);
        // Of two at the same moment, one deletes it.
        return attempt is not null && await db.SignInAttempts.Where(a => a.SecretHash == hash).ExecuteDeleteAsync(ct).ConfigureAwait(false) == 1
            && attempt.EndsAt > time.GetUtcNow()
            ? attempt
            : null;
    }

    private static bool Same(string? given, string expected) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(given ?? ""), Encoding.UTF8.GetBytes(expected));
}
