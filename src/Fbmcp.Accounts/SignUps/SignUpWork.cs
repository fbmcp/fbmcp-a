// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Accounts.Data;
using Fbmcp.Accounts.Mail;
using Fbmcp.Auth.Database;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace Fbmcp.Accounts.SignUps;

/// <summary>Works on the forms that were sent. The owner of the address learns the outcome from an email, and nobody else does.</summary>
internal sealed partial class SignUpWork(
    IServiceScopeFactory scopes, Secrets secrets, IAccounts accounts, MailQueue mails, MailTexts texts, TimeProvider time, ILogger<SignUpWork> log) : IWork
{
    private const int MostAttempts = 20;

    public static TimeSpan Every => TimeSpan.FromSeconds(30);

    public async Task<bool> NextAsync(CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        await using IDbContextTransaction tx = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);
        SignUpRequest? request = await db.SignUpRequests.FromSql($"SELECT * FROM sign_up_requests WHERE not_before <= {now} ORDER BY not_before LIMIT 1 FOR UPDATE SKIP LOCKED")
            .SingleOrDefaultAsync(ct).ConfigureAwait(false);
        if (request is null)
        {
            return false;
        }
        try
        {
            await WorkOnAsync(request, ct).ConfigureAwait(false);
            db.SignUpRequests.Remove(request);
        }
        catch (Fbmcp.Auth.AuthServiceException e)
        {
            request.Attempts++;
            request.NotBefore = now + Patience.After(request.Attempts);
            Failed(log, request.Id, request.Attempts, e.Message);
            if (request.Attempts >= MostAttempts)
            {
                db.SignUpRequests.Remove(request);
            }
        }
        await db.SaveChangesAsync(CancellationToken.None).ConfigureAwait(false);
        await tx.CommitAsync(CancellationToken.None).ConfigureAwait(false);
        return true;
    }

    private async Task WorkOnAsync(SignUpRequest request, CancellationToken ct)
    {
        string email = secrets.Open(request.Email, request.Id);
        byte[] mark = secrets.MarkOf(email);
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        // Without a new link the ones that were sent have to stay good: else anybody could keep the owner of an address from signing up.
        if (!await mails.MayAsync(MailKind.SignIn, email, ct).ConfigureAwait(false))
        {
            return;
        }
        SignUp? signUp = await db.SignUps.SingleOrDefaultAsync(s => s.EmailMark == mark, ct).ConfigureAwait(false);
        if (await accounts.FindAsync(email, ct).ConfigureAwait(false) is { } account)
        {
            // Someone who began here and never finished begins anew with an account of its own, so that the links in earlier emails are dead.
            // An account that was made in another way is not touched.
            if (account.HasPassword || signUp is null || !await accounts.RemoveUnfinishedAsync(account.UserId, ct).ConfigureAwait(false))
            {
                await mails.AddAsync(MailKind.AlreadyThere, texts.AlreadyThere(email), ct).ConfigureAwait(false);
                return;
            }
        }
        // Written down before the account is made: if this service stops in between, the next try finds that the account is one of these.
        if (signUp is null)
        {
            signUp = new SignUp { Id = Guid.NewGuid(), EmailMark = mark };
            db.SignUps.Add(signUp);
        }
        (signUp.UserId, signUp.TermsVersion, signUp.AcceptedAt, signUp.FinishedAt) = (null, request.TermsVersion, request.AcceptedAt, null);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        signUp.UserId = await accounts.CreateAsync(email, request.Factor, request.Invited, ct).ConfigureAwait(false);
        await db.SaveChangesAsync(CancellationToken.None).ConfigureAwait(false);
        Began(log, signUp.UserId);
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "User {UserId} signs up")]
    private static partial void Began(ILogger log, string userId);

    [LoggerMessage(Level = LogLevel.Error, Message = "Sign-up {Id} failed (attempt {Attempt}): {Reason}")]
    private static partial void Failed(ILogger log, Guid id, int attempt, string reason);
}
