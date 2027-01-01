// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Fbmcp.Accounts.Data;
using Fbmcp.Accounts.Mail;
using Fbmcp.Auth.Database;
using Microsoft.EntityFrameworkCore;

namespace Fbmcp.Accounts.Departures;

/// <summary>How an attempt to delete an account began.</summary>
internal enum Leaving
{
    Yes,
    NoSuchUser,
    IsStaff,
    AlreadyRunning,
}

/// <param name="WaitsFor">What the services still wait for.</param>
internal sealed record DepartureDto(
    Guid Id, string? Email, string? StartedBy, DateTimeOffset StartedAt, DateTimeOffset DueAt, DateTimeOffset? EndedAt, string? Outcome, string Step,
    IReadOnlyList<string> WaitsFor);

/// <summary>
/// The deletion of an account. It waits, and the user hears of it by email, so nobody who gets into an account for a moment
/// can destroy it. After that it cannot be stopped.
/// </summary>
internal sealed partial class Departures(
    IServiceScopeFactory scopes, Secrets secrets, AccountsOptions options, MailQueue mails, MailTexts texts, TimeProvider time, ILogger<Departures> log)
{
    /// <summary>For so long it can be stopped.</summary>
    public static readonly TimeSpan Wait = TimeSpan.FromHours(72);

    /// <param name="admin">Who was asked for it; null: the user did it alone.</param>
    public async Task<Leaving> StartAsync(Account? account, string? admin, CancellationToken ct)
    {
        if (account is not { HasPassword: true })
        {
            return Leaving.NoSuchUser;
        }
        if (account.IsStaff || account.IsAdmin)
        {
            return Leaving.IsStaff;
        }
        DateTimeOffset now = time.GetUtcNow();
        string secret = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var id = Guid.NewGuid();
        var departure = new Departure
        {
            Id = id,
            UserId = account.UserId,
            Email = secrets.Seal(account.Email, id),
            StartedBy = admin,
            StartedAt = now,
            DueAt = now + Wait,
            NotBefore = now + Wait,
            CancelHash = HashOf(secret),
        };
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        db.Departures.Add(departure);
        try
        {
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }
        catch (DbUpdateException e) when (e.InnerException is Npgsql.PostgresException { SqlState: Npgsql.PostgresErrorCodes.UniqueViolation })
        {
            return Leaving.AlreadyRunning;
        }
        Log(log, id, account.UserId, "asked for by " + (admin ?? "the user"));
        await mails.AddAsync(MailKind.Departure, texts.AccountWillBeDeleted(account.Email, admin is null, departure.DueAt, new Uri(options.Portal, "/stop-deletion#" + secret)), CancellationToken.None).ConfigureAwait(false);
        return Leaving.Yes;
    }

    /// <summary>When the account of a user is closed for good; null: nobody asked for it.</summary>
    public async Task<DateTimeOffset?> DueAsync(string userId, CancellationToken ct)
    {
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        return await scope.ServiceProvider.GetRequiredService<AccountsDbContext>().Departures
            .Where(d => d.UserId == userId && d.Outcome == null).Select(d => (DateTimeOffset?)d.DueAt).SingleOrDefaultAsync(ct).ConfigureAwait(false);
    }

    /// <summary>The user stops it with the link in the warning. False: there is nothing left to stop.</summary>
    public Task<bool> StopAsync(string? secret, CancellationToken ct)
    {
        byte[] hash = HashOf(secret ?? "");
        return StopAsync(db => db.Departures.Where(d => d.CancelHash == hash), DepartureOutcomes.StoppedByUser, "the user", ct);
    }

    /// <summary>The signed-in user stops it.</summary>
    public Task<bool> StopOwnAsync(string userId, CancellationToken ct) =>
        StopAsync(db => db.Departures.Where(d => d.UserId == userId), DepartureOutcomes.StoppedByUser, "the user", ct);

    /// <summary>An admin stops it.</summary>
    public Task<bool> StopAsync(Guid id, string admin, CancellationToken ct) =>
        StopAsync(db => db.Departures.Where(d => d.Id == id), DepartureOutcomes.StoppedByAdmin, admin, ct);

    public async Task<IReadOnlyList<DepartureDto>> ListAsync(CancellationToken ct)
    {
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        List<Departure> all = await scope.ServiceProvider.GetRequiredService<AccountsDbContext>().Departures.AsNoTracking().Include(d => d.Parts)
            .OrderBy(d => d.Outcome != null).ThenByDescending(d => d.StartedAt).Take(100).ToListAsync(ct).ConfigureAwait(false);
        return [.. all.Select(d => new DepartureDto(d.Id, d.Email is { } email ? secrets.Open(email, d.Id) : null, d.StartedBy, d.StartedAt, d.DueAt, d.EndedAt, d.Outcome, JsonNamingPolicy.CamelCase.ConvertName(d.Step.ToString()),
            [.. d.Parts.Where(p => p.Step == d.Step && p.DoneAt is null).OrderBy(p => p.Service, StringComparer.Ordinal).Select(p => p.WaitsFor is { } what ? $"{p.Service}: {what}" : p.Service)]))];
    }

    private async Task<bool> StopAsync(Func<AccountsDbContext, IQueryable<Departure>> which, string outcome, string who, CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        IQueryable<Departure> open = which(db).Where(d => d.Outcome == null && d.Step == DepartureStep.Waiting);
        if (await open.AsNoTracking().SingleOrDefaultAsync(ct).ConfigureAwait(false) is not { } found
            || await open.ExecuteUpdateAsync(s => s.SetProperty(d => d.Outcome, outcome).SetProperty(d => d.EndedAt, now).SetProperty(d => d.Email, (byte[]?)null), ct).ConfigureAwait(false) == 0)
        {
            return false;
        }
        Log(log, found.Id, found.UserId, "stopped by " + who);
        if (found.Email is { } email)
        {
            await mails.AddAsync(MailKind.Departure, texts.DepartureWasStopped(secrets.Open(email, found.Id)), CancellationToken.None).ConfigureAwait(false);
        }
        return true;
    }

    internal static byte[] HashOf(string secret) => SHA256.HashData(Encoding.UTF8.GetBytes(secret));

    [LoggerMessage(Level = LogLevel.Warning, Message = "Deletion {Id} of user {UserId}: {What}")]
    internal static partial void Log(ILogger log, Guid id, string userId, string what);
}
