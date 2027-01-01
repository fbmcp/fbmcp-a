// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;
using Fbmcp.Accounts.Data;
using Fbmcp.Auth.Database;
using Fbmcp.Auth.Identity;
using Fbmcp.Auth.Keys;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Fbmcp.Accounts.Departures;

/// <summary>Wakes the questions of the services that are held until there is somebody to forget.</summary>
internal sealed class LeaverBells
{
    private readonly ConcurrentDictionary<string, Bell<LeaverBells>> _bells = new(StringComparer.Ordinal);

    public Bell<LeaverBells> Of(string service) => _bells.GetOrAdd(service, _ => new Bell<LeaverBells>());
}

/// <summary>
/// Where the services fetch whom they have to forget. The certificate says which service asks, and it sees its own parts and
/// no others.
/// </summary>
internal static class LeaverEndpoints
{
    /// <summary>How long a question is held. The services wait a little longer.</summary>
    internal static readonly TimeSpan Hold = TimeSpan.FromSeconds(50);

    /// <summary>When a service waits for something, such as a booking platform, it is asked again after this.</summary>
    internal static readonly TimeSpan AskAgain = TimeSpan.FromMinutes(1);

    public static void Map(WebApplication app)
    {
        RouteGroupBuilder g = app.MapGroup(Paths.Leavers);
        g.MapGet("/lately", LatelyAsync);
        g.MapGet("/next", NextAsync);
        g.MapPost("/{id:guid}", AnswerAsync);
    }

    private static async Task<Results<Ok<IEnumerable<string>>, ProblemHttpResult>> LatelyAsync(ILeftLately left, CancellationToken ct)
    {
        try
        {
            return TypedResults.Ok((await left.ListAsync(ct).ConfigureAwait(false)).Select(l => l.UserId).Distinct(StringComparer.Ordinal));
        }
        catch (KeysUnavailableException)
        {
            return TypedResults.Problem("The key service does not answer.", statusCode: StatusCodes.Status503ServiceUnavailable);
        }
    }

    private static async Task<Results<Ok<Leaver>, NoContent>> NextAsync(HttpContext http, IServiceScopeFactory scopes, LeaverBells bells, TimeProvider time, CancellationToken ct)
    {
        string service = http.ServiceCaller()!;
        DateTimeOffset end = time.GetUtcNow() + Hold;
        while (true)
        {
            DateTimeOffset now = time.GetUtcNow();
            DateTimeOffset next = end;
            await using (AsyncServiceScope scope = scopes.CreateWorkerScope())
            {
                AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
                var first = await db.DepartureParts.Where(p => p.Service == service && p.DoneAt == null).OrderBy(p => p.NotBefore)
                    .Select(p => new { p.DepartureId, p.NotBefore }).FirstOrDefaultAsync(ct).ConfigureAwait(false);
                if (first is not null && first.NotBefore <= now)
                {
                    string user = await db.Departures.Where(d => d.Id == first.DepartureId).Select(d => d.UserId).SingleAsync(ct).ConfigureAwait(false);
                    return TypedResults.Ok(new Leaver(first.DepartureId, user));
                }
                next = first is not null && first.NotBefore < end ? first.NotBefore : end;
            }
            if (now >= end)
            {
                return TypedResults.NoContent();
            }
            await bells.Of(service).WaitAsync(next - now, time, ct).ConfigureAwait(false);
        }
    }

    private static async Task<NoContent> AnswerAsync(
        Guid id, [FromBody] LeaverAnswer body, HttpContext http, IServiceScopeFactory scopes, ILeftLately left, IAccounts accounts, Bell<DepartureWork> bell, TimeProvider time, CancellationToken ct)
    {
        string service = http.ServiceCaller()!;
        DateTimeOffset now = time.GetUtcNow(), later = now + AskAgain;
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        IQueryable<DeparturePart> asked = db.DepartureParts.Where(p => p.DepartureId == id && p.Service == service && p.DoneAt == null);
        if (body.WaitsFor is { } what)
        {
            string shown = what.Length <= 200 ? what : what[..200];
            await asked.ExecuteUpdateAsync(s => s.SetProperty(p => p.WaitsFor, shown).SetProperty(p => p.NotBefore, later), ct).ConfigureAwait(false);
            return TypedResults.NoContent();
        }
        // Only the houses can belong to several people, and only for a person who is leaving now. When the key service does not
        // answer, this fails and the service tells it again.
        if (service == ServiceNames.Houses && body.Ended is { Count: > 0 } ended && await asked.AnyAsync(ct).ConfigureAwait(false))
        {
            foreach (string owner in ended.Where(o => Guid.TryParseExact(o, "D", out _)))
            {
                if (await accounts.ReadAsync(owner, ct).ConfigureAwait(false) is not null)
                {
                    // No service can have the key of a person destroyed who did not ask for it.
                    throw new InvalidOperationException("The houses named a user as an owner who ended.");
                }
                await left.DestroyKeysAsync(owner, ct).ConfigureAwait(false);
            }
        }
        await asked.ExecuteUpdateAsync(s => s.SetProperty(p => p.DoneAt, now).SetProperty(p => p.WaitsFor, (string?)null), ct).ConfigureAwait(false);
        await db.Departures.Where(d => d.Id == id && d.Outcome == null).ExecuteUpdateAsync(s => s.SetProperty(d => d.NotBefore, now), ct).ConfigureAwait(false);
        bell.Ring();
        return TypedResults.NoContent();
    }
}
