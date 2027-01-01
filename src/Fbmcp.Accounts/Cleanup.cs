// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Accounts.Data;
using Fbmcp.Auth.Database;
using Microsoft.EntityFrameworkCore;

namespace Fbmcp.Accounts;

/// <summary>Deletes what is of no use any more, and the accounts that were begun and never finished.</summary>
internal sealed partial class Cleanup(IServiceScopeFactory scopes, IAccounts accounts, TimeProvider time, ILogger<Cleanup> log) : IWork
{
    /// <summary>So long after the form was sent, the account is either finished or removed.</summary>
    internal static readonly TimeSpan ToFinish = TimeSpan.FromDays(7);

    /// <summary>For so long an admin can look up who removed a second factor, or that an account was deleted.</summary>
    internal static readonly TimeSpan KeepRecoveries = TimeSpan.FromDays(365);

    public static TimeSpan Every => TimeSpan.FromHours(1);

    public async Task<bool> NextAsync(CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow(), day = now.AddDays(-1), begun = now - ToFinish, old = now - KeepRecoveries;
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        await db.UsedPuzzles.Where(p => p.EndsAt < now).ExecuteDeleteAsync(ct).ConfigureAwait(false);
        await db.MailCounts.Where(c => c.At < day).ExecuteDeleteAsync(ct).ConfigureAwait(false);
        await db.DownloadLinks.Where(l => l.EndsAt < now).ExecuteDeleteAsync(ct).ConfigureAwait(false);
        await db.Departures.Where(d => d.EndedAt < old).ExecuteDeleteAsync(ct).ConfigureAwait(false);
        await db.Recoveries.Where(r => r.EndedAt < old).ExecuteDeleteAsync(ct).ConfigureAwait(false);

        List<SignUp> open = await db.SignUps.Where(s => s.FinishedAt == null && s.AcceptedAt < begun).OrderBy(s => s.AcceptedAt).Take(100).ToListAsync(ct).ConfigureAwait(false);
        foreach (SignUp signUp in open)
        {
            Account? account = signUp.UserId is { } id ? await accounts.ReadAsync(id, ct).ConfigureAwait(false) : null;
            if (account?.HasPassword == true || (account is not null && !await accounts.RemoveUnfinishedAsync(account.UserId, ct).ConfigureAwait(false)))
            {
                (signUp.FinishedAt, signUp.EmailMark) = (now, null);
            }
            else
            {
                db.SignUps.Remove(signUp);
                NeverFinished(log, signUp.UserId ?? "-");
            }
            await db.SaveChangesAsync(CancellationToken.None).ConfigureAwait(false);
        }
        return open.Count == 100;
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "User {UserId} never finished signing up and was removed")]
    private static partial void NeverFinished(ILogger log, string userId);
}
