// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Buffers.Text;
using System.Collections.Frozen;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Fbmcp.Accounts.Data;
using Fbmcp.Accounts.Departures;
using Fbmcp.Accounts.Mail;
using Fbmcp.Auth;
using Fbmcp.Auth.Database;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Fbmcp.Accounts.Own;

/// <param name="DeletedAt">When the account is closed for good; null: nobody asked for it.</param>
/// <param name="Staff">An account of staff cannot be deleted by its user.</param>
/// <param name="Terms">Null: this portal has no terms of its own, or they do not count for staff.</param>
internal sealed record OwnAccountDto(string? Email, bool Staff, DateTimeOffset? DeletedAt, OwnTerms? Terms);

/// <param name="Accepted">The newest version the user agreed to; null: none.</param>
internal sealed record OwnTerms(Uri Page, Uri Privacy, Uri Agreement, Uri Suppliers, Uri GuestNotice, string Version, string? Accepted, DateTimeOffset? AcceptedAt);

internal sealed record AcceptTerms(string? Version);

internal sealed record RedeemLink(string? Secret);

/// <summary>What users do with their own account: read about it, get a copy of their data, agree to new terms, and delete it.</summary>
internal sealed class OwnAccounts(IServiceScopeFactory scopes, IAccounts accounts, AccountsOptions options, MailQueue mails, MailTexts texts, TimeProvider time)
{
    /// <summary>For so long the link to the copy works.</summary>
    internal static readonly TimeSpan LinkLasts = TimeSpan.FromMinutes(60);

    public async Task<OwnTerms?> TermsAsync(string userId, CancellationToken ct)
    {
        if (options.Terms is not { } terms)
        {
            return null;
        }
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        var newest = await db.Agreements.Where(a => a.UserId == userId).Select(a => new { a.TermsVersion, a.AcceptedAt })
            .Concat(db.SignUps.Where(s => s.UserId == userId).Select(s => new { s.TermsVersion, s.AcceptedAt }))
            .OrderByDescending(a => a.AcceptedAt).FirstOrDefaultAsync(ct).ConfigureAwait(false);
        return new OwnTerms(terms.Page, terms.Privacy, terms.Agreement, terms.Suppliers, terms.GuestNotice, terms.Version, newest?.TermsVersion, newest?.AcceptedAt);
    }

    /// <returns>False: this is not the version that counts now.</returns>
    public async Task<bool> AcceptAsync(string userId, string? version, CancellationToken ct)
    {
        if (options.Terms?.Version is not { } now || version != now)
        {
            return false;
        }
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        DateTimeOffset at = time.GetUtcNow();
        var id = Guid.NewGuid();
        await scope.ServiceProvider.GetRequiredService<AccountsDbContext>().Database.ExecuteSqlAsync(
            $"INSERT INTO agreements (id, user_id, terms_version, accepted_at) VALUES ({id}, {userId}, {now}, {at}) ON CONFLICT DO NOTHING", ct).ConfigureAwait(false);
        return true;
    }

    /// <summary>Sends the link to the copy. A newer link replaces the one before.</summary>
    /// <returns>False: the account has no email address, or got too many.</returns>
    public async Task<bool> SendLinkAsync(string userId, CancellationToken ct)
    {
        if (await accounts.ReadAsync(userId, ct).ConfigureAwait(false) is not { Email: { Length: > 0 } email })
        {
            return false;
        }
        if (!await mails.MayAsync(MailKind.Download, email, ct).ConfigureAwait(false))
        {
            return false;
        }
        string secret = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        await db.DownloadLinks.Where(l => l.UserId == userId).ExecuteDeleteAsync(ct).ConfigureAwait(false);
        db.DownloadLinks.Add(new DownloadLink { SecretHash = Departures.Departures.HashOf(secret), UserId = userId, EndsAt = time.GetUtcNow() + LinkLasts });
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        return await mails.AddAsync(MailKind.Download, texts.Download(email, LinkLasts, secret), CancellationToken.None).ConfigureAwait(false);
    }

    /// <summary>Whether the link counts: it is this user's, was not used, and is not too old. It stays good.</summary>
    public async Task<bool> MayRedeemAsync(string userId, string? secret, CancellationToken ct)
    {
        byte[] hash = Departures.Departures.HashOf(secret ?? "");
        DateTimeOffset now = time.GetUtcNow();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        return await scope.ServiceProvider.GetRequiredService<AccountsDbContext>().DownloadLinks
            .AnyAsync(l => l.SecretHash == hash && l.UserId == userId && l.EndsAt > now, ct).ConfigureAwait(false);
    }

    /// <summary>Uses up the link. False: it does not count, or was used in the meantime.</summary>
    public async Task<bool> RedeemAsync(string userId, string? secret, CancellationToken ct)
    {
        byte[] hash = Departures.Departures.HashOf(secret ?? "");
        DateTimeOffset now = time.GetUtcNow();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        return await scope.ServiceProvider.GetRequiredService<AccountsDbContext>().DownloadLinks
            .Where(l => l.SecretHash == hash && l.UserId == userId && l.EndsAt > now).ExecuteDeleteAsync(ct).ConfigureAwait(false) == 1;
    }

    /// <summary>What the sign-in and this service keep about the user.</summary>
    public async Task WriteAsync(string userId, string userName, IEnumerable<string> roles, OwnRows to)
    {
        Account? account = await accounts.ReadAsync(userId, to.Stop).ConfigureAwait(false);
        await to.AddAsync("Account", new JsonObject
        {
            ["id"] = userId,
            ["name"] = userName,
            ["email"] = account?.Email,
            ["rights"] = string.Join(", ", roles),
            ["hasSecondStep"] = account?.HasFactor,
        }).ConfigureAwait(false);
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        foreach (var a in await db.SignUps.Where(s => s.UserId == userId).Select(s => new { s.TermsVersion, s.AcceptedAt })
            .Concat(db.Agreements.Where(a => a.UserId == userId).Select(a => new { a.TermsVersion, a.AcceptedAt })).OrderBy(a => a.AcceptedAt).ToListAsync(to.Stop).ConfigureAwait(false))
        {
            await to.AddAsync("Terms you agreed to", new JsonObject { ["version"] = a.TermsVersion, ["at"] = At(a.AcceptedAt) }).ConfigureAwait(false);
        }
        foreach (Recovery r in await db.Recoveries.AsNoTracking().Where(r => r.UserId == userId).OrderBy(r => r.StartedAt).ToListAsync(to.Stop).ConfigureAwait(false))
        {
            await to.AddAsync("Lost second steps", new JsonObject { ["startedAt"] = At(r.StartedAt), ["endedAt"] = r.EndedAt is { } e ? At(e) : null, ["outcome"] = r.Outcome }).ConfigureAwait(false);
        }
        foreach (Departure d in await db.Departures.AsNoTracking().Where(d => d.UserId == userId).OrderBy(d => d.StartedAt).ToListAsync(to.Stop).ConfigureAwait(false))
        {
            await to.AddAsync("Requests to delete the account", new JsonObject { ["startedAt"] = At(d.StartedAt), ["endedAt"] = d.EndedAt is { } e ? At(e) : null, ["outcome"] = d.Outcome }).ConfigureAwait(false);
        }
        await foreach (AccountEvent e in accounts.EventsAsync(userId, to.Stop).ConfigureAwait(false))
        {
            await to.AddAsync("Log of your sign-ins", new JsonObject { ["at"] = At(e.At), ["what"] = e.What, ["name"] = e.Name, ["internetAddress"] = e.Address, ["error"] = e.Error }).ConfigureAwait(false);
        }

        static string At(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
    }
}

internal static class OwnEndpoints
{
    internal static readonly FrozenDictionary<string, string> Calls = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["getOwnAccount"] = Permissions.AccountManage,
        ["sendOwnDataLink"] = Permissions.AccountManage,
        ["redeemOwnDataLink"] = Permissions.AccountManage,
        ["deleteOwnAccount"] = Permissions.AccountManage,
        // Neither gives anything away, so they do not ask for the second step again.
        ["acceptTerms"] = Permissions.RecordsUse,
        ["keepOwnAccount"] = Permissions.RecordsUse,
    }.ToFrozenDictionary(StringComparer.Ordinal);

    public static void Map(WebApplication app)
    {
        RouteGroupBuilder own = app.MapGroup("/v1/account").RequirePermissions(Calls);
        own.MapGet("", ReadAsync).WithName("getOwnAccount");
        own.MapPost("/terms", AcceptAsync).WithName("acceptTerms");
        own.MapPost("/data-link", SendLinkAsync).WithName("sendOwnDataLink");
        own.MapPost("/data", RedeemAsync).WithName("redeemOwnDataLink");
        own.MapPost("/deletion", DeleteAsync).WithName("deleteOwnAccount");
        own.MapDelete("/deletion", KeepAsync).WithName("keepOwnAccount");
    }

    private static async Task<Ok<OwnAccountDto>> ReadAsync(ClaimsPrincipal who, IAccounts accounts, OwnAccounts own, Departures.Departures departures, CancellationToken ct)
    {
        string user = who.User().UserId;
        Account? account = await accounts.ReadAsync(user, ct).ConfigureAwait(false);
        bool staff = account?.IsStaff == true;
        return TypedResults.Ok(new OwnAccountDto(
            account?.Email, staff, await departures.DueAsync(user, ct).ConfigureAwait(false), staff ? null : await own.TermsAsync(user, ct).ConfigureAwait(false)));
    }

    private static async Task<Results<NoContent, ProblemHttpResult>> AcceptAsync([FromBody] AcceptTerms body, ClaimsPrincipal who, OwnAccounts own, CancellationToken ct) =>
        await own.AcceptAsync(who.User().UserId, body.Version, ct).ConfigureAwait(false)
            ? TypedResults.NoContent()
            : TypedResults.Problem("The terms have changed since this page was opened. Open it again.", statusCode: StatusCodes.Status409Conflict);

    private static async Task<Results<Accepted, ProblemHttpResult>> SendLinkAsync(ClaimsPrincipal who, OwnAccounts own, CancellationToken ct) =>
        await own.SendLinkAsync(who.User().UserId, ct).ConfigureAwait(false)
            ? TypedResults.Accepted((string?)null)
            : TypedResults.Problem("No more links can be sent now. Use the newest one, or try again in an hour.", statusCode: StatusCodes.Status429TooManyRequests);

    private static async Task RedeemAsync([FromBody] RedeemLink body, HttpContext http, OwnAccounts own, CancellationToken ct)
    {
        AuthUser user = http.User.User();
        using var rows = new MemoryStream();
        // The link is used up last: when something does not answer, it stays good.
        bool counts = await own.MayRedeemAsync(user.UserId, body.Secret, ct).ConfigureAwait(false);
        if (counts)
        {
            await own.WriteAsync(user.UserId, user.UserName, user.Roles, new OwnRows(rows, ct)).ConfigureAwait(false);
        }
        if (!counts || !await own.RedeemAsync(user.UserId, body.Secret, ct).ConfigureAwait(false))
        {
            await TypedResults.Problem("This link was used already, is too old, or is for another account.", statusCode: StatusCodes.Status410Gone).ExecuteAsync(http).ConfigureAwait(false);
            return;
        }
        http.Response.ContentType = OwnDataEndpoints.ContentType;
        rows.Position = 0;
        await rows.CopyToAsync(http.Response.Body, ct).ConfigureAwait(false);
    }

    private static async Task<Results<NoContent, ProblemHttpResult>> DeleteAsync(ClaimsPrincipal who, IAccounts accounts, Departures.Departures departures, CancellationToken ct) =>
        DepartureEndpoints.Refusal(await departures.StartAsync(await accounts.ReadAsync(who.User().UserId, ct).ConfigureAwait(false), null, ct).ConfigureAwait(false)) is { } no
            ? no
            : TypedResults.NoContent();

    private static async Task<Results<NoContent, NotFound>> KeepAsync(ClaimsPrincipal who, Departures.Departures departures, CancellationToken ct) =>
        await departures.StopOwnAsync(who.User().UserId, ct).ConfigureAwait(false) ? TypedResults.NoContent() : TypedResults.NotFound();
}
