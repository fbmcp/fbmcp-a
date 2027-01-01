// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Nodes;
using Fbmcp.Auth.Database;
using Fbmcp.Auth.Identity;
using Fbmcp.Gateway.Data;
using Fbmcp.Gateway.Forwarding;
using Fbmcp.Gateway.Requests;
using Fbmcp.Gateway.Sessions;
using Microsoft.EntityFrameworkCore;

namespace Fbmcp.Gateway.Own;

/// <summary>Removes what the gateway keeps about a person: their sessions. The numbers of their requests end by themselves.</summary>
internal sealed class Leavers(GatewayDbContext db) : IForgetsPeople
{
    public async Task<string?> ForgetAsync(string userId, CancellationToken ct)
    {
        await db.Sessions.Where(s => s.UserId == userId).ExecuteDeleteAsync(ct).ConfigureAwait(false);
        return null;
    }
}

/// <summary>
/// The copy of everything about a user. It is put together when the user opens the link in the email, and is stored
/// nowhere. Each service gives what it has to the user's own token.
/// </summary>
internal static class MyData
{
    private const long FormBytes = 8 * 1024;

    private sealed record Source(string Folder, Upstream From, string Path, HttpClient Client);

    /// <summary>The services with data of users, in the order of the folders. fbmcp-accounts is asked last: it uses up the link.</summary>
    private static readonly (string Service, string Folder, string Path)[] Sources =
    [
        (ServiceNames.Houses, "Houses", "/api/v1" + OwnDataEndpoints.Path),
        (ServiceNames.Messages, "Guest messages", "/api/v1" + OwnDataEndpoints.Path),
        (ServiceNames.Core, "Boards and reports", "/api/v1" + OwnDataEndpoints.Path),
        (ServiceNames.Accounts, "Account", "/v1/account/data"),
    ];

    /// <summary>Only so many are made at once, as each stays in memory until it is whole.</summary>
    private static readonly SemaphoreSlim AtOnce = new(4);

    public static void Map(WebApplication app)
    {
        if (app.Configuration["Services:Accounts"] is not { Length: > 0 })
        {
            return;
        }
        ServiceIdentity identity = app.Services.GetRequiredService<ServiceIdentity>();
        var sources = new List<Source>();
        foreach ((string service, string folder, string path) in Sources)
        {
            Upstream from = Array.Find(Upstream.All, u => u.Service == service)!;
            if (app.Configuration[from.Setting] is { Length: > 0 } address)
            {
                var client = new HttpClient(identity.HandlerTo(service)) { BaseAddress = new Uri(address), Timeout = TimeSpan.FromMinutes(5) };
                app.Lifetime.ApplicationStopped.Register(client.Dispose);
                sources.Add(new Source(folder, from, path, client));
            }
        }
        app.MapPost(Paths.MyData, http => SendAsync(http, sources)).WithMetadata(new BodyLimit(FormBytes));
    }

    private static async Task SendAsync(HttpContext http, List<Source> sources)
    {
        OpenSession session = RequestCheck.SessionOf(http);
        SessionStore sessions = http.RequestServices.GetRequiredService<SessionStore>();
        if (!http.RequestServices.GetRequiredService<Limits>().Allows(Limit.CopiesPerUser, session.UserId))
        {
            await http.RefuseAsync(Rules.TooMany).ConfigureAwait(false);
            return;
        }
        using var body = new MemoryStream();
        await http.Request.Body.CopyToAsync(body, http.RequestAborted).ConfigureAwait(false);
        await AtOnce.WaitAsync(http.RequestAborted).ConfigureAwait(false);
        try
        {
            DateTimeOffset now = http.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow();
            using var archive = new Archive(now);
            foreach (Source source in sources)
            {
                if (await ForwardEndpoints.TokenAsync(http, sessions, session, source.From).ConfigureAwait(false) is not { } token)
                {
                    await http.RefuseAsync(Rules.SignedOut).ConfigureAwait(false);
                    return;
                }
                using var request = new HttpRequestMessage(HttpMethod.Post, source.Path);
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                bool last = source.From.Service == ServiceNames.Accounts;
                if (last)
                {
                    await AddSessionsAsync(http, archive, session).ConfigureAwait(false);
                    request.Content = new ByteArrayContent(body.ToArray());
                    request.Content.Headers.ContentType = new("application/json");
                }
                using HttpResponseMessage answer = await source.Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, http.RequestAborted).ConfigureAwait(false);
                if (answer.StatusCode == HttpStatusCode.Forbidden && answer.Headers.TryGetValues(Refusal.RuleHeader, out IEnumerable<string>? rule) && rule.Contains(Rules.Confirm, StringComparer.Ordinal))
                {
                    await http.RefuseAsync(Rules.Confirm).ConfigureAwait(false);
                    return;
                }
                if (last && answer.StatusCode is HttpStatusCode.Gone or HttpStatusCode.BadRequest)
                {
                    await TypedResults.Problem("This link was used already, is too old, or is for another account.", statusCode: StatusCodes.Status410Gone).ExecuteAsync(http).ConfigureAwait(false);
                    return;
                }
                answer.EnsureSuccessStatusCode();
                await archive.AddAsync(source.Folder, await answer.Content.ReadAsStreamAsync(http.RequestAborted).ConfigureAwait(false), http.RequestAborted).ConfigureAwait(false);
            }
            MemoryStream zip = await archive.EndAsync(http.RequestAborted).ConfigureAwait(false);
            http.Response.Headers.CacheControl = "no-store";
            http.Response.Headers.XContentTypeOptions = "nosniff";
            http.Response.ContentType = "application/zip";
            http.Response.ContentLength = zip.Length;
            http.Response.Headers.ContentDisposition = $"attachment; filename=\"my-data-{now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}.zip\"";
            await zip.CopyToAsync(http.Response.Body, http.RequestAborted).ConfigureAwait(false);
        }
        catch (Exception e) when (!http.Response.HasStarted && !http.RequestAborted.IsCancellationRequested && e is HttpRequestException or IOException or JsonException or OperationCanceledException)
        {
            // Nothing that is not whole is given out.
            http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(MyData)).NotWhole(e);
            await TypedResults.Problem("Not everything could be read. Try again in a few minutes.", statusCode: StatusCodes.Status502BadGateway).ExecuteAsync(http).ConfigureAwait(false);
        }
        finally
        {
            AtOnce.Release();
        }
    }

    private static async Task AddSessionsAsync(HttpContext http, Archive archive, OpenSession session)
    {
        using var lines = new MemoryStream();
        var rows = new OwnRows(lines, http.RequestAborted);
        foreach (SessionDto s in await http.RequestServices.GetRequiredService<SessionStore>().ListAsync(session, http.RequestAborted).ConfigureAwait(false))
        {
            await rows.AddAsync("Signed in browsers", new JsonObject { ["browser"] = s.Browser, ["signedInAt"] = At(s.SignedInAt), ["lastSeenAt"] = At(s.LastSeenAt) }).ConfigureAwait(false);
        }
        lines.Position = 0;
        await archive.AddAsync("Account", lines, http.RequestAborted).ConfigureAwait(false);

        static string At(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
    }
}

internal static partial class MyDataLog
{
    [LoggerMessage(1, LogLevel.Error, "The copy of a user's data could not be put together.")]
    public static partial void NotWhole(this ILogger log, Exception e);
}
