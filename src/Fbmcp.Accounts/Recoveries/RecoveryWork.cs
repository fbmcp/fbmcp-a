// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Accounts.Data;
using Fbmcp.Auth.Database;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace Fbmcp.Accounts.Recoveries;

/// <summary>Removes the second factor of a user whose wait is over and who did not stop it.</summary>
internal sealed class RecoveryWork(IServiceScopeFactory scopes, IAccounts accounts, TimeProvider time, ILogger<Recoveries> log) : IWork
{
    private static readonly TimeSpan Again = TimeSpan.FromMinutes(5);

    public static TimeSpan Every => TimeSpan.FromMinutes(1);

    public async Task<bool> NextAsync(CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        await using IDbContextTransaction tx = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);
        Recovery? due = await db.Recoveries.FromSql($"SELECT * FROM recoveries WHERE outcome IS NULL AND due_at <= {now} ORDER BY due_at LIMIT 1 FOR UPDATE SKIP LOCKED")
            .SingleOrDefaultAsync(ct).ConfigureAwait(false);
        if (due is null)
        {
            return false;
        }
        try
        {
            bool done = await accounts.ResetFactorAsync(due.UserId, ct).ConfigureAwait(false);
            (due.Outcome, due.EndedAt) = (done ? RecoveryOutcomes.Done : RecoveryOutcomes.NotForThisUser, now);
        }
        catch (Fbmcp.Auth.AuthServiceException)
        {
            // Others may be due too, so this one goes behind them.
            due.DueAt = now + Again;
        }
        await db.SaveChangesAsync(CancellationToken.None).ConfigureAwait(false);
        await tx.CommitAsync(CancellationToken.None).ConfigureAwait(false);
        Recoveries.Log(log, due.Id, due.UserId, due.Outcome ?? "tried, and will be tried again");
        return true;
    }
}
