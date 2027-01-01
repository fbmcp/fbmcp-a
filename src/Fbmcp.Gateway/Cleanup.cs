// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth.Database;
using Fbmcp.Gateway.Data;
using Microsoft.EntityFrameworkCore;

namespace Fbmcp.Gateway;

/// <summary>Deletes what has ended. Every copy of the gateway does it; twice does no harm.</summary>
internal sealed partial class Cleanup(IServiceScopeFactory scopes, TimeProvider time, ILogger<Cleanup> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1), time);
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
        {
            try
            {
                await RunAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is Npgsql.NpgsqlException or InvalidOperationException or TimeoutException)
            {
                Failed(log, e.Message);
            }
        }
    }

    public async Task RunAsync(CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        GatewayDbContext db = scope.ServiceProvider.GetRequiredService<GatewayDbContext>();
        await db.UsedNumbers.Where(x => x.EndsAt < now).ExecuteDeleteAsync(ct).ConfigureAwait(false);
        await db.SignInAttempts.Where(x => x.EndsAt < now).ExecuteDeleteAsync(ct).ConfigureAwait(false);
        await db.Sessions.Where(x => x.EndsAt < now).ExecuteDeleteAsync(ct).ConfigureAwait(false);
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Ended sessions could not be deleted ({Reason}). The next time is in a minute.")]
    private static partial void Failed(ILogger log, string reason);
}
