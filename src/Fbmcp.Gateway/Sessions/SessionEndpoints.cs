// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Gateway.Requests;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;

namespace Fbmcp.Gateway.Sessions;

/// <param name="PublicKey">The public half of the key the browser has just made (P-256, SPKI, base64).</param>
/// <param name="ReturnTo">The page of the portal to open afterwards.</param>
/// <param name="Again">The user gives password and second factor also when they are signed in.</param>
internal sealed record SignInRequest(string? PublicKey, string? ReturnTo, bool Again = false);

/// <param name="Address">Where the browser signs in.</param>
internal sealed record SignInResponse(string Address);

/// <param name="UserId">Whose session it is.</param>
internal sealed record CurrentSession(string UserId);

/// <summary>Signing in and out, and the user's list of sessions.</summary>
internal static class SessionEndpoints
{
    // Sent when Keycloak's page leads back here, which a strict cookie would not be.
    public const string AttemptCookie = "__Host-fbmcp-sign-in";

    public static void Map(WebApplication app)
    {
        app.MapPost(Paths.SignIn, StartAsync).WithMetadata(new NeedsNoSession(), new BodyLimit(8 * 1024));
        app.MapGet(Paths.Callback, FinishAsync).WithMetadata(new NeedsNoSession());
        app.MapGet(Paths.Session, CurrentAsync);
        app.MapGet(Paths.Session + "/all", ListAsync);
        app.MapDelete(Paths.Session + "/{id:guid}", EndAsync);
        app.MapPost(Paths.Session + "/sign-out", SignOutAsync);
        app.MapPost(Paths.Session + "/refresh", RefreshAsync);
    }

    private static async Task<IResult> StartAsync(
        [FromBody] SignInRequest body, HttpContext http, SignIns signIns, Limits limits, GatewayOptions options, CancellationToken ct)
    {
        // The page of another site can send this too, and would then decide where the user lands.
        if (!RequestCheck.IsFromPortal(http, options))
        {
            await http.RefuseAsync(Rules.OtherSite).ConfigureAwait(false);
            return TypedResults.Empty;
        }
        if (!limits.Allows(Limit.SignInsPerAddress, Limits.AddressOf(http)))
        {
            await http.RefuseAsync(Rules.TooMany).ConfigureAwait(false);
            return TypedResults.Empty;
        }
        if (SignIns.ReadPublicKey(body.PublicKey) is not { } key)
        {
            return TypedResults.Problem("publicKey is not a P-256 public key.", statusCode: StatusCodes.Status400BadRequest);
        }
        (SessionSecret secret, string address) = await signIns.StartAsync(key, signIns.PageOf(body.ReturnTo), body.Again, ct).ConfigureAwait(false);
        CookieOptions cookie = HostCookie(SameSiteMode.Lax);
        cookie.MaxAge = SignIns.Lasts;
        http.Response.Cookies.Append(AttemptCookie, secret.Text, cookie);
        return TypedResults.Ok(new SignInResponse(address));
    }

    private static async Task<RedirectHttpResult> FinishAsync(
        HttpContext http, SignIns signIns, [FromQuery] string? state, [FromQuery] string? iss, [FromQuery] string? code, CancellationToken ct)
    {
        string? attempt = http.Request.Cookies[AttemptCookie];
        http.Response.Cookies.Delete(AttemptCookie, HostCookie(SameSiteMode.Lax));
        // The address holds the code, and no other page needs to know it.
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
        if (await signIns.FinishAsync(attempt, state, iss, code, BrowserNames.Of(http.Request.Headers.UserAgent), ct).ConfigureAwait(false) is not { } done)
        {
            return TypedResults.Redirect("/signed-out?reason=failed");
        }
        // Without an end of its own, the browser forgets it when it closes.
        http.Response.Cookies.Append(RequestCheck.Cookie, done.Secret.Text, HostCookie(SameSiteMode.Strict));
        return TypedResults.Redirect(done.ReturnTo);
    }

    private static async Task<IResult> CurrentAsync(HttpContext http, SessionStore sessions, CancellationToken ct) =>
        await StillCountsAsync(http, sessions, ct).ConfigureAwait(false) is { } session ? TypedResults.Ok(new CurrentSession(session.UserId)) : TypedResults.Empty;

    private static async Task<IResult> ListAsync(HttpContext http, SessionStore sessions, CancellationToken ct) =>
        await StillCountsAsync(http, sessions, ct).ConfigureAwait(false) is { } session
            ? TypedResults.Ok(await sessions.ListAsync(session, ct).ConfigureAwait(false))
            : TypedResults.Empty;

    private static async Task<IResult> EndAsync(Guid id, HttpContext http, SessionStore sessions, CancellationToken ct)
    {
        if (await StillCountsAsync(http, sessions, ct).ConfigureAwait(false) is not { } session)
        {
            return TypedResults.Empty;
        }
        if (!await sessions.EndAsync(session.UserId, id, ct).ConfigureAwait(false))
        {
            return TypedResults.NotFound();
        }
        if (id == session.Id)
        {
            http.Response.Cookies.Delete(RequestCheck.Cookie, HostCookie(SameSiteMode.Strict));
        }
        return TypedResults.NoContent();
    }

    /// <summary>The portal asks for it after the user got more rights, which only new tokens name.</summary>
    private static async Task<IResult> RefreshAsync(HttpContext http, SessionStore sessions, CancellationToken ct)
    {
        if (await StillCountsAsync(http, sessions, ct).ConfigureAwait(false) is not { } session)
        {
            return TypedResults.Empty;
        }
        if (!await sessions.RefreshAsync(session, ct).ConfigureAwait(false))
        {
            await http.RefuseAsync(Rules.SignedOut).ConfigureAwait(false);
            return TypedResults.Empty;
        }
        return TypedResults.NoContent();
    }

    private static async Task<IResult> SignOutAsync(HttpContext http, SessionStore sessions, CancellationToken ct)
    {
        OpenSession session = RequestCheck.SessionOf(http);
        await sessions.EndAsync(session.UserId, session.Id, ct).ConfigureAwait(false);
        http.Response.Cookies.Delete(RequestCheck.Cookie, HostCookie(SameSiteMode.Strict));
        return TypedResults.NoContent();
    }

    // The gateway answers these itself, so no service asks whether the user is still allowed.
    private static async Task<OpenSession?> StillCountsAsync(HttpContext http, SessionStore sessions, CancellationToken ct)
    {
        OpenSession session = RequestCheck.SessionOf(http);
        if (await sessions.CountsAsync(session, ct).ConfigureAwait(false))
        {
            return session;
        }
        await http.RefuseAsync(Rules.SignedOut).ConfigureAwait(false);
        return null;
    }

    private static CookieOptions HostCookie(SameSiteMode sameSite) => new()
    {
        HttpOnly = true,
        Secure = true,
        Path = "/",
        SameSite = sameSite,
        IsEssential = true,
    };
}
