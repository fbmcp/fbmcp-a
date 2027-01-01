// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Globalization;
using Fbmcp.Auth.Identity;
using Fbmcp.Gateway.Sessions;
using Microsoft.AspNetCore.Http.Features;

namespace Fbmcp.Gateway.Requests;

/// <summary>An endpoint that needs no session: signing in and signing up. All others need one.</summary>
internal sealed class NeedsNoSession;

/// <summary>The largest body an endpoint takes. Without it there is a small one.</summary>
internal sealed record BodyLimit(long Bytes)
{
    public const long Usual = 1024 * 1024;
}

/// <summary>
/// The door of the portal's API. A request passes only with the cookie of a session and the signature of the browser that
/// began it, and only once. A copied cookie has no such signature, and a copied request has been used.
/// </summary>
internal sealed class RequestCheck(SessionStore sessions, Limits limits, Room room, TimeProvider time) : IMiddleware
{
    // The host prefix makes a browser take it only over https, for this host alone and for all its paths.
    public const string Cookie = "__Host-fbmcp-session";

    public async Task InvokeAsync(HttpContext context, RequestDelegate next)
    {
        context.Response.Headers["X-Request-Id"] = ServiceHosting.RequestId();
        context.Response.Headers.CacheControl = "no-store";
        if (context.GetEndpoint() is not { } endpoint)
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }
        if (!limits.Allows(Limit.RequestsPerAddress, Limits.AddressOf(context)))
        {
            await context.RefuseAsync(Rules.TooMany).ConfigureAwait(false);
            return;
        }
        using IDisposable? place = room.Enter(context, out string full);
        if (place is null)
        {
            await context.RefuseAsync(full).ConfigureAwait(false);
            return;
        }
        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } size)
        {
            size.MaxRequestBodySize = endpoint.Metadata.GetMetadata<BodyLimit>()?.Bytes ?? BodyLimit.Usual;
        }
        if (endpoint.Metadata.GetMetadata<NeedsNoSession>() is not null)
        {
            await next(context).ConfigureAwait(false);
            return;
        }
        if (IsFromOtherSite(context))
        {
            await context.RefuseAsync(Rules.OtherSite).ConfigureAwait(false);
            return;
        }
        if (await sessions.FindAsync(context.Request.Cookies[Cookie], context.RequestAborted).ConfigureAwait(false) is not { } session)
        {
            await context.RefuseAsync(Rules.SignedOut).ConfigureAwait(false);
            return;
        }
        if (await SignatureProblemAsync(context, session).ConfigureAwait(false) is { } problem)
        {
            await context.RefuseAsync(problem).ConfigureAwait(false);
            return;
        }
        if (!limits.Allows(Limit.RequestsPerUser, session.UserId))
        {
            await context.RefuseAsync(Rules.TooMany).ConfigureAwait(false);
            return;
        }
        context.Features.Set(session);
        await next(context).ConfigureAwait(false);
    }

    /// <summary>Browsers say from where a request comes. An address typed by the user or a link counts as another site too.</summary>
    public static bool IsFromOtherSite(HttpContext http) =>
        http.Request.Headers["Sec-Fetch-Site"].ToString() is { Length: > 0 } from && from != "same-origin";

    /// <summary>Whether a page of the portal itself sends this. For what needs no session, because a page of another site could send it too.</summary>
    public static bool IsFromPortal(HttpContext http, GatewayOptions options) => http.Request.Headers.Origin.ToString() == options.Origin && !IsFromOtherSite(http);

    /// <summary>The session of a request that has passed.</summary>
    public static OpenSession SessionOf(HttpContext http) => http.Features.Get<OpenSession>() ?? throw new InvalidOperationException("The request was not checked.");

    private async Task<string?> SignatureProblemAsync(HttpContext http, OpenSession session)
    {
        string target = http.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget;
        if (SignedRequest.Read(http.Request.Headers) is not { } signed || !signed.IsSignedBy(session.PublicKey, http.Request.Method, target))
        {
            return Rules.Signature;
        }
        DateTimeOffset now = time.GetUtcNow();
        if ((now - signed.At).Duration() > SignedRequest.Window)
        {
            http.Response.Headers[Refusal.TimeHeader] = now.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);
            return Rules.Clock;
        }
        // Kept longer than the request itself counts, because the clocks of several copies are not quite the same.
        if (!await sessions.TakeNumberAsync(session.Id, signed.Number, signed.At + (2 * SignedRequest.Window), http.RequestAborted).ConfigureAwait(false))
        {
            return Rules.Repeated;
        }
        var body = new SignedBody(http.Request.Body, signed.BodyHash);
        http.Response.RegisterForDispose(body);
        try
        {
            await body.BeginAsync(http.RequestAborted).ConfigureAwait(false);
        }
        catch (OtherBodyException)
        {
            return Rules.Signature;
        }
        http.Request.Body = body;
        return null;
    }
}
