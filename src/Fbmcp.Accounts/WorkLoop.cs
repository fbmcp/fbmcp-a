// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Threading.Channels;
using Fbmcp.Auth;

namespace Fbmcp.Accounts;

/// <summary>Work that waits in the database.</summary>
internal interface IWork
{
    /// <summary>How long it may wait when nobody says that there is some.</summary>
    static abstract TimeSpan Every { get; }

    /// <summary>Does the next piece; false when there is none.</summary>
    Task<bool> NextAsync(CancellationToken ct);
}

/// <summary>Says that there is work, so that it begins at once.</summary>
internal sealed class Bell<TWork>
{
    private readonly Channel<bool> _rung = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });

    public void Ring() => _rung.Writer.TryWrite(true);

    public async Task WaitAsync(TimeSpan atMost, TimeProvider time, CancellationToken ct)
    {
        using var enough = new CancellationTokenSource(atMost, time);
        using var either = CancellationTokenSource.CreateLinkedTokenSource(enough.Token, ct);
        try
        {
            await _rung.Reader.ReadAsync(either.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
        }
    }
}

/// <summary>Does one kind of work, piece after piece, for as long as the service runs.</summary>
internal sealed partial class WorkLoop<TWork>(IServiceProvider services, Bell<TWork> bell, TimeProvider time, ILogger<TWork> log) : BackgroundService
    where TWork : class, IWork
{
    private static readonly TimeSpan AfterFailure = TimeSpan.FromMinutes(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            TimeSpan wait = TWork.Every;
            try
            {
                TWork work = services.GetRequiredService<TWork>();
                while (await work.NextAsync(stoppingToken).ConfigureAwait(false))
                {
                }
            }
            catch (Exception e) when (e is Npgsql.NpgsqlException or InvalidOperationException or TimeoutException or AuthServiceException or Microsoft.EntityFrameworkCore.DbUpdateException)
            {
                Failed(log, e.Message);
                wait = wait < AfterFailure ? wait : AfterFailure;
            }
            try
            {
                await bell.WaitAsync(wait, time, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "This will be tried again: {Reason}")]
    private static partial void Failed(ILogger log, string reason);
}

/// <summary>How long to wait after a try that failed: a minute, then twice as long each time, at most half an hour.</summary>
internal static class Patience
{
    public static TimeSpan After(int attempts) => TimeSpan.FromMinutes(Math.Min(30, Math.Pow(2, Math.Min(attempts, 10) - 1)));
}
