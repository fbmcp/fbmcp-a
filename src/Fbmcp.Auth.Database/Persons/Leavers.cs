// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Fbmcp.Auth.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Fbmcp.Auth.Database;

/// <summary>Removes what a service keeps about a person whose account is deleted.</summary>
public interface IForgetsPeople
{
    /// <summary>
    /// Removes everything about the user. It may be asked for again at any time, also when nothing is left. It runs in a
    /// scope that works across users.
    /// </summary>
    /// <returns>What it still waits for, in a few words without personal details; null: nothing is left.</returns>
    Task<string?> ForgetAsync(string userId, CancellationToken ct);

    /// <summary>
    /// The owners who were several people and ended with this one. Their keys have to be destroyed too. It answers the same
    /// when it is asked again.
    /// </summary>
    Task<IReadOnlyList<string>> EndedAsync(string userId, CancellationToken ct) => Task.FromResult<IReadOnlyList<string>>([]);
}

/// <summary>A person whom a service has to forget.</summary>
public sealed record Leaver(Guid Id, string UserId);

/// <summary>What a service answers about a <see cref="Leaver"/>.</summary>
/// <param name="Ended">See <see cref="IForgetsPeople.EndedAsync"/>.</param>
public sealed record LeaverAnswer(string? WaitsFor, IReadOnlyList<string>? Ended = null);

/// <summary>
/// Asks fbmcp-accounts whom to forget, and tells it when that is done. The service asks and is not asked: there is no call
/// that deletes a person, and the certificate decides whose tasks it gets. fbmcp-accounts holds the question until there is
/// somebody.
/// </summary>
internal sealed partial class LeaversWorker(
    IServiceScopeFactory scopes, IHttpClientFactory http, TimeProvider time, ILogger<LeaversWorker> log) : BackgroundService
{
    public const string Client = "fbmcp-leavers", Path = "internal/v1/leavers";

    /// <summary>Longer than fbmcp-accounts holds the question.</summary>
    public static readonly TimeSpan Patience = TimeSpan.FromSeconds(75);
    private static readonly TimeSpan AfterFailure = TimeSpan.FromSeconds(15);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // The database may have been brought back from a backup in which those who left lately still are.
        Queue<string>? lately = null;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                lately ??= new(await ReadAsync<List<string>>(Path + "/lately", stoppingToken).ConfigureAwait(false) ?? []);
                for (int i = lately.Count; i > 0; i--)
                {
                    string user = lately.Dequeue();
                    if ((await ForgetAsync(user, stoppingToken).ConfigureAwait(false)).WaitsFor is not null)
                    {
                        lately.Enqueue(user);
                    }
                }
                if (await ReadAsync<Leaver>(Path + "/next", stoppingToken).ConfigureAwait(false) is { } leaver)
                {
                    LeaverAnswer answer = await ForgetAsync(leaver.UserId, stoppingToken).ConfigureAwait(false);
                    using HttpResponseMessage told = await http.CreateClient(Client).PostAsJsonAsync($"{Path}/{leaver.Id}", answer, stoppingToken).ConfigureAwait(false);
                    told.EnsureSuccessStatusCode();
                }
            }
            catch (Exception e) when (!stoppingToken.IsCancellationRequested)
            {
                Failed(log, e);
                await Task.Delay(AfterFailure, time, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private async Task<LeaverAnswer> ForgetAsync(string user, CancellationToken ct)
    {
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        IForgetsPeople people = scope.ServiceProvider.GetRequiredService<IForgetsPeople>();
        string? waits = await people.ForgetAsync(user, ct).ConfigureAwait(false);
        Forgotten(log, user, waits ?? "nothing is left");
        return new LeaverAnswer(waits, waits is null ? await people.EndedAsync(user, ct).ConfigureAwait(false) : null);
    }

    private async Task<T?> ReadAsync<T>(string path, CancellationToken ct)
        where T : class
    {
        using HttpResponseMessage answer = await http.CreateClient(Client).GetAsync(path, ct).ConfigureAwait(false);
        answer.EnsureSuccessStatusCode();
        return answer.StatusCode == HttpStatusCode.NoContent ? null : await answer.Content.ReadFromJsonAsync<T>(JsonSerializerOptions.Web, ct).ConfigureAwait(false);
    }

    [LoggerMessage(1, LogLevel.Information, "User {UserId} is being forgotten: {What}")]
    private static partial void Forgotten(ILogger log, string userId, string what);

    [LoggerMessage(2, LogLevel.Warning, "Who has to be forgotten could not be asked, or not be finished. It is tried again.")]
    private static partial void Failed(ILogger log, Exception e);
}

public static class LeaversSetup
{
    /// <summary>
    /// Lets the service forget people who delete their account. Without fbmcp-accounts nobody can delete their own account,
    /// and nothing is started.
    /// </summary>
    /// <param name="accounts">The address of fbmcp-accounts.</param>
    public static IServiceCollection AddLeavers<T>(this IServiceCollection s, string? accounts)
        where T : class, IForgetsPeople
    {
        s.AddScoped<IForgetsPeople, T>();
        if (accounts is not { Length: > 0 })
        {
            return s;
        }
        s.AddHttpClient(LeaversWorker.Client, c =>
        {
            c.BaseAddress = new Uri(accounts.TrimEnd('/') + "/");
            c.Timeout = LeaversWorker.Patience;
        }).ToService(ServiceNames.Accounts);
        return s.AddHostedService<LeaversWorker>();
    }
}
