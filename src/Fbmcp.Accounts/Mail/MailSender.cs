// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Text.Json;
using Fbmcp.Accounts.Data;
using Fbmcp.Auth.Database;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace Fbmcp.Accounts.Mail;

/// <summary>Hands the waiting emails to the provider. An email is deleted as soon as it is gone.</summary>
internal sealed partial class MailSender(IServiceScopeFactory scopes, Secrets secrets, Brevo brevo, TimeProvider time, ILogger<MailSender> log) : IWork
{
    public static TimeSpan Every => TimeSpan.FromSeconds(30);

    public async Task<bool> NextAsync(CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        await using IDbContextTransaction tx = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);
        // Another copy of this service takes another one.
        Data.Mail? mail = await db.Mails.FromSql($"SELECT * FROM mails WHERE not_before <= {now} ORDER BY not_before LIMIT 1 FOR UPDATE SKIP LOCKED")
            .SingleOrDefaultAsync(ct).ConfigureAwait(false);
        if (mail is null)
        {
            return false;
        }
        Handed handed = mail.EndsAt <= now ? Handed.Refused : await brevo.SendAsync(JsonSerializer.Deserialize<Letter>(secrets.Open(mail.Content, mail.Id))!, ct).ConfigureAwait(false);
        if (handed == Handed.Later)
        {
            mail.Attempts++;
            mail.NotBefore = now + Patience.After(mail.Attempts);
        }
        else
        {
            if (handed == Handed.Refused)
            {
                GivenUp(log, mail.Id, mail.Attempts + 1);
            }
            db.Mails.Remove(mail);
        }
        await db.SaveChangesAsync(CancellationToken.None).ConfigureAwait(false);
        await tx.CommitAsync(CancellationToken.None).ConfigureAwait(false);
        return true;
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Email {Id} was given up after {Attempts} attempts")]
    private static partial void GivenUp(ILogger log, Guid id, int attempts);
}
