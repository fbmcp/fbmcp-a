// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth;
using Fbmcp.Auth.Database;
using Fbmcp.Auth.Identity;
using Fbmcp.Gateway.Requests;
using Fbmcp.Gateway.Sessions;
using Yarp.ReverseProxy.Forwarder;

namespace Fbmcp.Gateway.Forwarding;

/// <summary>
/// Passes a checked request on to its service, with a token of its user that is good for that service alone. What a user may
/// do there is for the service to decide.
/// </summary>
internal static class ForwardEndpoints
{
    /// <summary>The largest file a user may upload, as fbmcp-c has it.</summary>
    private const long UploadBytes = 512L * 1024 * 1024;

    // The browser may send these and no others.
    private static readonly string[] Methods = ["GET", "POST", "PUT", "PATCH", "DELETE"];

    private static readonly ForwarderRequestConfig Request = new()
    {
        // The assistant may think for minutes before the next word.
        ActivityTimeout = TimeSpan.FromMinutes(10),
        // Streams stay open for long, and one connection of HTTP/2 carries only so many.
        Version = System.Net.HttpVersion.Version11,
        VersionPolicy = HttpVersionPolicy.RequestVersionExact,
    };

    public static void Map(WebApplication app)
    {
        ServiceIdentity identity = app.Services.GetRequiredService<ServiceIdentity>();
        foreach (Upstream upstream in Upstream.All)
        {
            if (app.Configuration[upstream.Setting] is not { Length: > 0 } address)
            {
                continue;
            }
            var uri = new Uri(address);
            if (uri.Scheme != Uri.UriSchemeHttps)
            {
                throw new InvalidOperationException($"{upstream.Setting} has to be an https address.");
            }
            var client = new HttpMessageInvoker(identity.HandlerTo(upstream.Service));
            app.Lifetime.ApplicationStopped.Register(client.Dispose);
            RequestDelegate forward = http => ForwardAsync(http, upstream, uri.GetLeftPart(UriPartial.Authority), client);
            string root = $"{Paths.Root}/{upstream.Path}";
            app.MapMethods(root + "/{**path}", Methods, forward).WithMetadata(new BodyLimit(upstream.BodyBytes));
            if (upstream.Service == ServiceNames.Core)
            {
                app.MapMethods(root + "/api/v1/workflows/{workflow}/ingest", ["POST"], forward).WithMetadata(new BodyLimit(UploadBytes), Limit.UploadsPerUser);
                app.MapMethods(root + "/api/v1/stream/{**path}", ["GET"], forward).WithMetadata(new BodyLimit(0), new StaysOpen());
            }
            if (upstream.Service == ServiceNames.Assist)
            {
                app.MapMethods(root + "/v1/chat", ["POST"], forward).WithMetadata(Limit.QuestionsPerUser, new StaysOpen());
            }
        }
    }

    private static async Task ForwardAsync(HttpContext http, Upstream upstream, string address, HttpMessageInvoker client)
    {
        OpenSession session = RequestCheck.SessionOf(http);
        SessionStore sessions = http.RequestServices.GetRequiredService<SessionStore>();
        if (!http.Request.Path.StartsWithSegments($"{Paths.Root}/{upstream.Path}", StringComparison.Ordinal, out PathString path)
            || path.Value?.StartsWith(upstream.Below, StringComparison.Ordinal) != true
            // A user gets this with the link in the email, and no other way.
            || path.Value.EndsWith(OwnDataEndpoints.Path, StringComparison.OrdinalIgnoreCase))
        {
            http.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }
        Limit? counted = http.GetEndpoint()?.Metadata.OfType<Limit>().Cast<Limit?>().FirstOrDefault()
            ?? (upstream.Changes && !HttpMethods.IsGet(http.Request.Method) ? Limit.ChangesPerUser : null);
        if (counted is { } limit && !http.RequestServices.GetRequiredService<Limits>().Allows(limit, session.UserId))
        {
            await http.RefuseAsync(Rules.TooMany).ConfigureAwait(false);
            return;
        }
        if (await TokenAsync(http, sessions, session, upstream).ConfigureAwait(false) is not { } token)
        {
            await http.RefuseAsync(Rules.SignedOut).ConfigureAwait(false);
            return;
        }
        // An answer that is still being sent ends with the session.
        string? cookie = http.Request.Cookies[RequestCheck.Cookie];
        LiveAccess.Watch(http, null, async ct => await sessions.FindAsync(cookie, ct).ConfigureAwait(false) is { } now && await sessions.CountsAsync(now, ct).ConfigureAwait(false));

        ForwarderError error = await http.RequestServices.GetRequiredService<IHttpForwarder>()
            .SendAsync(http, address, client, Request, new ServiceRequest(path, token, sessions, session), http.RequestAborted).ConfigureAwait(false);
        if (error != ForwarderError.None && !http.Response.HasStarted && http.GetForwarderErrorFeature()?.Exception is { } e && Has<OtherBodyException>(e))
        {
            await http.RefuseAsync(Rules.Signature).ConfigureAwait(false);
        }
    }

    // Null when the session has ended. Keycloak also refuses to exchange its token then.
    internal static async Task<string?> TokenAsync(HttpContext http, SessionStore sessions, OpenSession session, Upstream upstream)
    {
        string? own = await sessions.TokenAsync(session, http.RequestAborted).ConfigureAwait(false);
        if (own is null || upstream.Audience is not { } audience)
        {
            return own;
        }
        try
        {
            return await http.RequestServices.GetRequiredService<AuthApiClient>().ExchangeAsync(own, audience, http.RequestAborted).ConfigureAwait(false);
        }
        catch (AuthServiceException) when (!http.RequestAborted.IsCancellationRequested)
        {
            if (await sessions.CountsAsync(session, http.RequestAborted).ConfigureAwait(false))
            {
                throw;
            }
            return null;
        }
    }

    private static bool Has<T>(Exception e) where T : Exception =>
        e is T || (e is AggregateException all ? all.InnerExceptions.Any(Has<T>) : e.InnerException is { } inner && Has<T>(inner));
}
