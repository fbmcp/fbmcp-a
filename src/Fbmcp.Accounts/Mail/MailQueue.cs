// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Text.Json;
using Fbmcp.Accounts.Data;
using Fbmcp.Auth.Database;
using Microsoft.EntityFrameworkCore;

namespace Fbmcp.Accounts.Mail;

/// <summary>Why an email is sent. Each kind is counted for itself, so that one does not use up the other's.</summary>
internal enum MailKind
{
    /// <summary>Written by Keycloak: links to set up an account or a new password.</summary>
    SignIn,
    AlreadyThere,
    Recovery,
    Invitation,
    Cleanings,
    Download,
    Departure,
}

/// <summary>The emails that wait to be sent. They wait here for as long as the mail provider does not answer.</summary>
internal sealed partial class MailQueue(IServiceScopeFactory scopes, Secrets secrets, Bell<MailSender> bell, TimeProvider time, ILogger<MailQueue> log)
{
    /// <summary>A link in an email is good for no longer than this.</summary>
    private static readonly TimeSpan Useful = TimeSpan.FromHours(24);

    private const int PerHour = 6, PerDay = 15;

    /// <summary>False: this address has got so many of this kind that one more would only be a nuisance.</summary>
    public async Task<bool> AddAsync(MailKind kind, Letter letter, CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow();
        byte[] mark = MarkOf(kind, letter.To);
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        if (!await MayAsync(db, mark, ct).ConfigureAwait(false))
        {
            TooMany(log, kind);
            return false;
        }
        var id = Guid.NewGuid();
        db.MailCounts.Add(new MailCount { Id = Guid.NewGuid(), Mark = mark, At = now });
        db.Mails.Add(new Data.Mail { Id = id, Content = secrets.Seal(JsonSerializer.Serialize(letter), id), NotBefore = now, EndsAt = now + Useful });
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        bell.Ring();
        return true;
    }

    /// <summary>Whether <see cref="AddAsync"/> would take one more of this kind for this address.</summary>
    public async Task<bool> MayAsync(MailKind kind, string to, CancellationToken ct)
    {
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        return await MayAsync(scope.ServiceProvider.GetRequiredService<AccountsDbContext>(), MarkOf(kind, to), ct).ConfigureAwait(false);
    }

    private async Task<bool> MayAsync(AccountsDbContext db, byte[] mark, CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow(), hour = now.AddHours(-1), day = now.AddDays(-1);
        return await db.MailCounts.CountAsync(c => c.Mark == mark && c.At > day, ct).ConfigureAwait(false) < PerDay
            && await db.MailCounts.CountAsync(c => c.Mark == mark && c.At > hour, ct).ConfigureAwait(false) < PerHour;
    }

    private byte[] MarkOf(MailKind kind, string to) => secrets.Mark("mail " + kind, to);

    [LoggerMessage(Level = LogLevel.Warning, Message = "An email of the kind {Kind} was not sent: this address got too many")]
    private static partial void TooMany(ILogger log, MailKind kind);
}
