// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Accounts.Data;
using Fbmcp.Accounts.Mail;
using Fbmcp.Auth;
using Fbmcp.Auth.Database;
using Fbmcp.Auth.Identity;
using Fbmcp.Auth.Keys;
using Microsoft.EntityFrameworkCore;

namespace Fbmcp.Accounts.Departures;

/// <summary>
/// Deletes accounts step by step. Each step can be done again, and is saved when it is finished, so the work goes on where
/// it was after any failure.
/// </summary>
internal sealed class DepartureWork(
    IServiceScopeFactory scopes, IAccounts accounts, ILeftLately left, Brevo brevo, MailQueue mails, MailTexts texts, Secrets secrets, LeaverBells bells, TimeProvider time, ILogger<Departures> log) : IWork
{
    /// <summary>Until then, tokens of closed sessions have ended, and nobody can write anything new for the user.</summary>
    internal static readonly TimeSpan TokensEnd = TimeSpan.FromMinutes(10);

    /// <summary>What was still under way when the services forgot the user is over.</summary>
    internal static readonly TimeSpan BeforeAgain = TimeSpan.FromHours(1);

    /// <summary>The last email has arrived, or was given up.</summary>
    internal static readonly TimeSpan BeforeMailProvider = TimeSpan.FromHours(25);

    /// <summary>A step takes no longer, so another copy of this service leaves it alone until then.</summary>
    private static readonly TimeSpan Claim = TimeSpan.FromMinutes(5);

    public static TimeSpan Every => TimeSpan.FromMinutes(1);

    public async Task<bool> NextAsync(CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow(), until = now + Claim;
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        Departure? due = (await db.Departures.FromSql($"""
            UPDATE departures SET not_before = {until} WHERE id = (
                SELECT id FROM departures WHERE outcome IS NULL AND not_before <= {now} ORDER BY not_before LIMIT 1 FOR UPDATE SKIP LOCKED)
            RETURNING *
            """).ToListAsync(ct).ConfigureAwait(false)).SingleOrDefault();
        if (due is null)
        {
            return false;
        }
        DepartureStep before = due.Step;
        try
        {
            if (!await StepAsync(db, due, now, ct).ConfigureAwait(false))
            {
                return true;
            }
            due.Attempts = 0;
        }
        catch (Exception e) when (e is AuthServiceException or KeysUnavailableException)
        {
            due.Attempts++;
            due.NotBefore = now + Patience.After(due.Attempts);
            Departures.Log(log, due.Id, due.UserId, $"{before} will be tried again: {e.Message}");
        }
        await db.SaveChangesAsync(CancellationToken.None).ConfigureAwait(false);
        if (due.Step != before || due.Outcome is not null)
        {
            Departures.Log(log, due.Id, due.UserId, due.Outcome ?? "next is " + due.Step);
            foreach (string service in AccountsOptions.Keepers)
            {
                bells.Of(service).Ring();
            }
        }
        return true;
    }

    /// <returns>False when somebody stopped it just now.</returns>
    private async Task<bool> StepAsync(AccountsDbContext db, Departure d, DateTimeOffset now, CancellationToken ct)
    {
        switch (d.Step)
        {
            case DepartureStep.Waiting:
                if (await accounts.ReadAsync(d.UserId, ct).ConfigureAwait(false) is { IsStaff: true } or { IsAdmin: true })
                {
                    (d.Outcome, d.EndedAt, d.Email) = (DepartureOutcomes.NotForThisUser, now, null);
                    return true;
                }
                // From here on it cannot be stopped.
                if (await db.Departures.Where(x => x.Id == d.Id && x.Outcome == null && x.Step == DepartureStep.Waiting)
                    .ExecuteUpdateAsync(s => s.SetProperty(x => x.Step, DepartureStep.Closing), ct).ConfigureAwait(false) == 0)
                {
                    return false;
                }
                Go(d, DepartureStep.Closing, now);
                return true;

            case DepartureStep.Closing:
                if (!await accounts.CloseAsync(d.UserId, ct).ConfigureAwait(false))
                {
                    (d.Outcome, d.EndedAt, d.Email) = (DepartureOutcomes.NotForThisUser, now, null);
                    return true;
                }
                // Before anything is deleted: a backup that is brought back later must not bring the person back.
                await left.AddAsync(d.UserId, ct).ConfigureAwait(false);
                await AskAsync(db, d, DepartureStep.Forgetting, AccountsOptions.Keepers.Where(s => s != ServiceNames.Messages), now + TokensEnd, ct).ConfigureAwait(false);
                return true;

            case DepartureStep.Forgetting:
                return await WhenForgottenAsync(db, d, ct).ConfigureAwait(false)
                    && await AskAsync(db, d, DepartureStep.Messages, AccountsOptions.Keepers.Where(s => s == ServiceNames.Messages), now, ct).ConfigureAwait(false);

            case DepartureStep.Messages:
                return await WhenForgottenAsync(db, d, ct).ConfigureAwait(false)
                    && await AskAsync(db, d, DepartureStep.Again, AccountsOptions.Keepers, now + BeforeAgain, ct).ConfigureAwait(false);

            case DepartureStep.Again:
                if (await WhenForgottenAsync(db, d, ct).ConfigureAwait(false))
                {
                    Go(d, DepartureStep.Keys, now);
                    return true;
                }
                return false;

            case DepartureStep.Keys:
                await left.DestroyKeysAsync(d.UserId, ct).ConfigureAwait(false);
                Go(d, DepartureStep.Account, now);
                return true;

            case DepartureStep.Account:
                // Closed once more, in case an admin opened it in Keycloak meanwhile.
                if (!await accounts.CloseAsync(d.UserId, ct).ConfigureAwait(false) || !await accounts.RemoveClosedAsync(d.UserId, ct).ConfigureAwait(false))
                {
                    throw new AuthServiceException("The account could not be removed.");
                }
                await ForgetOwnAsync(db, d.UserId, ct).ConfigureAwait(false);
                if (d.Email is null)
                {
                    (d.Outcome, d.EndedAt) = (DepartureOutcomes.Done, now);
                    return true;
                }
                await mails.AddAsync(MailKind.Departure, texts.AccountWasDeleted(secrets.Open(d.Email, d.Id)), ct).ConfigureAwait(false);
                Go(d, DepartureStep.MailProvider, now + BeforeMailProvider);
                return true;

            case DepartureStep.MailProvider:
                if (!await brevo.ForgetAsync(secrets.Open(d.Email!, d.Id), ct).ConfigureAwait(false))
                {
                    throw new AuthServiceException("The mail provider did not forget the address.");
                }
                (d.Outcome, d.EndedAt, d.Email) = (DepartureOutcomes.Done, now, null);
                return true;

            default:
                throw new InvalidOperationException($"Nothing is known about the step {d.Step}.");
        }
    }

    /// <summary>What this service itself keeps about a user, apart from the deletion.</summary>
    internal static async Task ForgetOwnAsync(AccountsDbContext db, string userId, CancellationToken ct)
    {
        await db.SignUps.Where(s => s.UserId == userId).ExecuteDeleteAsync(ct).ConfigureAwait(false);
        await db.Agreements.Where(a => a.UserId == userId).ExecuteDeleteAsync(ct).ConfigureAwait(false);
        await db.DownloadLinks.Where(l => l.UserId == userId).ExecuteDeleteAsync(ct).ConfigureAwait(false);
        await db.Recoveries.Where(r => r.UserId == userId).ExecuteDeleteAsync(ct).ConfigureAwait(false);
    }

    private static void Go(Departure d, DepartureStep step, DateTimeOffset at) => (d.Step, d.NotBefore) = (step, at);

    /// <summary>Gives each of the services its part of the next step. They fetch it themselves.</summary>
    private static async Task<bool> AskAsync(AccountsDbContext db, Departure d, DepartureStep step, IEnumerable<string> services, DateTimeOffset at, CancellationToken ct)
    {
        // A step that broke off may have left some.
        List<string> there = await db.DepartureParts.Where(p => p.DepartureId == d.Id && p.Step == step).Select(p => p.Service).ToListAsync(ct).ConfigureAwait(false);
        db.DepartureParts.AddRange(services.Except(there, StringComparer.Ordinal).Select(s => new DeparturePart { DepartureId = d.Id, Step = step, Service = s, NotBefore = at }));
        Go(d, step, at);
        return true;
    }

    /// <returns>
    /// Whether every service did its part. Otherwise it is looked at again when one answers: the work was put off before this
    /// look, so an answer that arrives now brings it forward.
    /// </returns>
    private static async Task<bool> WhenForgottenAsync(AccountsDbContext db, Departure d, CancellationToken ct) =>
        !await db.DepartureParts.AnyAsync(p => p.DepartureId == d.Id && p.Step == d.Step && p.DoneAt == null, ct).ConfigureAwait(false);
}

/// <summary>
/// After a database was brought back from a backup, people who left since are in it again. This deletes them once more. Each
/// service does the same for its own database when it starts.
/// </summary>
internal sealed class LeftAgain(IServiceScopeFactory scopes, IAccounts accounts, ILeftLately left, Bell<DepartureWork> bell, TimeProvider time, ILogger<Departures> log) : IWork
{
    public static TimeSpan Every => TimeSpan.FromHours(24);

    public async Task<bool> NextAsync(CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow();
        try
        {
            foreach (string user in (await left.ListAsync(ct).ConfigureAwait(false)).Select(l => l.UserId).Distinct(StringComparer.Ordinal))
            {
                await using AsyncServiceScope scope = scopes.CreateWorkerScope();
                AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
                if (await db.Departures.AnyAsync(d => d.UserId == user && d.Outcome == null && d.Step != DepartureStep.Waiting, ct).ConfigureAwait(false))
                {
                    continue;
                }
                await left.DestroyKeysAsync(user, ct).ConfigureAwait(false);
                await DepartureWork.ForgetOwnAsync(db, user, ct).ConfigureAwait(false);
                if (await accounts.ReadAsync(user, ct).ConfigureAwait(false) is null)
                {
                    continue;
                }
                // One that still waited when the backup was made goes on as the new one.
                await db.Departures.Where(d => d.UserId == user && d.Outcome == null).ExecuteDeleteAsync(ct).ConfigureAwait(false);
                var id = Guid.NewGuid();
                db.Departures.Add(new Departure { Id = id, UserId = user, StartedBy = "a backup that was brought back", StartedAt = now, DueAt = now, NotBefore = now, Step = DepartureStep.Closing });
                await db.SaveChangesAsync(ct).ConfigureAwait(false);
                Departures.Log(log, id, user, "the user left before and is there again");
                bell.Ring();
            }
        }
        catch (KeysUnavailableException e)
        {
            throw new InvalidOperationException("Who left lately is not known: " + e.Message, e);
        }
        return false;
    }
}
