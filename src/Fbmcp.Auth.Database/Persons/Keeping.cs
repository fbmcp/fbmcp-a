// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Fbmcp.Auth.Database;

/// <summary>Deletes what a service has kept long enough.</summary>
public interface IDeletesOld
{
    /// <summary>It runs every day, in a scope that works across users.</summary>
    Task RunAsync(CancellationToken ct);
}

/// <summary>Starts the daily deletion. After a failure it is tried again soon.</summary>
internal sealed partial class KeepingWorker(IServiceScopeFactory scopes, TimeProvider time, ILogger<KeepingWorker> log) : BackgroundService
{
    private static readonly TimeSpan Day = TimeSpan.FromDays(1), AfterFailure = TimeSpan.FromMinutes(5);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            TimeSpan wait = Day;
            try
            {
                await using AsyncServiceScope scope = scopes.CreateWorkerScope();
                await scope.ServiceProvider.GetRequiredService<IDeletesOld>().RunAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception e) when (!stoppingToken.IsCancellationRequested)
            {
                Failed(log, e);
                wait = AfterFailure;
            }
            catch (OperationCanceledException)
            {
                return;
            }
            await Task.Delay(wait, time, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    [LoggerMessage(1, LogLevel.Error, "What was kept long enough could not be deleted. It is tried again.")]
    private static partial void Failed(ILogger log, Exception e);
}

public static class KeepingSetup
{
    public static IServiceCollection AddDailyDeletion<T>(this IServiceCollection s)
        where T : class, IDeletesOld =>
        s.AddScoped<IDeletesOld, T>().AddHostedService<KeepingWorker>();

    /// <summary>The setting <c>Keeping:{name}Days</c>.</summary>
    /// <param name="usual">Without the setting.</param>
    /// <exception cref="InvalidOperationException">It is no possible number of days, so the program does not start: nothing may be kept for ever by mistake, or deleted at once.</exception>
    public static int KeepingDays(this IConfiguration config, string name, int usual)
    {
        int days = config.GetValue($"Keeping:{name}Days", usual);
        return days is >= 1 and <= 36_500 ? days : throw new InvalidOperationException($"Keeping:{name}Days must be between 1 and 36500.");
    }
}
