// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Fbmcp.Accounts.Data;
using Fbmcp.Accounts.Mail;
using Fbmcp.Auth.Database;
using Microsoft.EntityFrameworkCore;

namespace Fbmcp.Accounts.Recoveries;

/// <summary>How an attempt to start a recovery ended.</summary>
internal enum Started
{
    Yes,

    /// <summary>The second factor was removed earlier and no new one set up, so a new link is on its way at once.</summary>
    NewLink,
    NoSuchUser,
    IsAdmin,
    AlreadyRunning,
}

/// <summary>The recoveries of users who lost their second factor and their recovery codes.</summary>
internal sealed partial class Recoveries(
    IServiceScopeFactory scopes, Secrets secrets, IAccounts accounts, AccountsOptions options, MailQueue mails, MailTexts texts, TimeProvider time, ILogger<Recoveries> log)
{
    /// <summary>The owner of the account has this long to stop it.</summary>
    public static readonly TimeSpan Wait = TimeSpan.FromHours(72);

    public async Task<Started> StartAsync(string email, string admin, CancellationToken ct)
    {
        if (await accounts.FindAsync(email, ct).ConfigureAwait(false) is not { HasPassword: true } account)
        {
            return Started.NoSuchUser;
        }
        if (account.IsAdmin)
        {
            return Started.IsAdmin;
        }
        DateTimeOffset now = time.GetUtcNow();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        if (await db.Recoveries.AnyAsync(r => r.UserId == account.UserId && r.Outcome == null, ct).ConfigureAwait(false))
        {
            return Started.AlreadyRunning;
        }
        // They waited once, and did not use the link in time.
        bool waited = !account.HasFactor && await db.Recoveries.AnyAsync(
            r => r.UserId == account.UserId && r.Outcome == RecoveryOutcomes.Done && r.EndedAt > now.AddDays(-30), ct).ConfigureAwait(false);
        string secret = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var id = Guid.NewGuid();
        var recovery = new Recovery
        {
            Id = id,
            UserId = account.UserId,
            Email = secrets.Seal(account.Email, id),
            StartedBy = admin,
            StartedAt = now,
            DueAt = waited ? now : now + Wait,
            CancelHash = HashOf(secret),
        };
        db.Recoveries.Add(recovery);
        try
        {
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }
        catch (DbUpdateException e) when (e.InnerException is Npgsql.PostgresException { SqlState: Npgsql.PostgresErrorCodes.UniqueViolation })
        {
            return Started.AlreadyRunning;
        }
        Log(log, id, account.UserId, "started by " + admin);
        if (waited)
        {
            return Started.NewLink;
        }
        // The secret is behind the # of the address, which a browser sends to no server.
        await mails.AddAsync(MailKind.Recovery, texts.FactorWillBeRemoved(account.Email, recovery.DueAt, new Uri(options.Portal, "/stop-recovery#" + secret)), CancellationToken.None).ConfigureAwait(false);
        return Started.Yes;
    }

    /// <summary>The user stops it with the link in the warning. False: there is nothing left to stop.</summary>
    public Task<bool> StopAsync(string? secret, CancellationToken ct)
    {
        byte[] hash = HashOf(secret ?? "");
        return StopAsync(db => db.Recoveries.Where(r => r.CancelHash == hash && r.Outcome == null), RecoveryOutcomes.CancelledByUser, "the user", ct);
    }

    /// <summary>An admin stops it.</summary>
    public Task<bool> StopAsync(Guid id, string admin, CancellationToken ct) =>
        StopAsync(db => db.Recoveries.Where(r => r.Id == id && r.Outcome == null), RecoveryOutcomes.CancelledByAdmin, admin, ct);

    public async Task<IReadOnlyList<RecoveryDto>> ListAsync(CancellationToken ct)
    {
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        List<Recovery> all = await scope.ServiceProvider.GetRequiredService<AccountsDbContext>().Recoveries.AsNoTracking()
            .OrderBy(r => r.Outcome != null).ThenByDescending(r => r.StartedAt).Take(100).ToListAsync(ct).ConfigureAwait(false);
        return [.. all.Select(r => new RecoveryDto(r.Id, secrets.Open(r.Email, r.Id), r.StartedBy, r.StartedAt, r.DueAt, r.EndedAt, r.Outcome))];
    }

    private async Task<bool> StopAsync(Func<AccountsDbContext, IQueryable<Recovery>> which, string outcome, string who, CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        if (await which(db).AsNoTracking().SingleOrDefaultAsync(ct).ConfigureAwait(false) is not { } found
            // If the removal is under way, this waits for it and then finds nothing to stop.
            || await which(db).ExecuteUpdateAsync(s => s.SetProperty(r => r.Outcome, outcome).SetProperty(r => r.EndedAt, now), ct).ConfigureAwait(false) == 0)
        {
            return false;
        }
        Log(log, found.Id, found.UserId, "stopped by " + who);
        await mails.AddAsync(MailKind.Recovery, texts.RecoveryWasStopped(secrets.Open(found.Email, found.Id)), CancellationToken.None).ConfigureAwait(false);
        return true;
    }

    private static byte[] HashOf(string secret) => SHA256.HashData(Encoding.UTF8.GetBytes(secret));

    [LoggerMessage(Level = LogLevel.Warning, Message = "Recovery {Id} of user {UserId}: {What}")]
    internal static partial void Log(ILogger log, Guid id, string userId, string what);
}
