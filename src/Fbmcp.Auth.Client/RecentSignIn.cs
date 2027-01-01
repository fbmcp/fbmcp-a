// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Claims;
using Fbmcp.Auth.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Fbmcp.Auth;

/// <summary>
/// Whoever changes the installation, or gives others a way to their records, has signed in a moment ago, with password and second factor. So a computer that is left
/// open changes nothing. The portal asks for a new sign-in when it is refused with <see cref="Refusal"/>.
/// </summary>
internal sealed class RecentSignIn : AuthorizationHandler<RecentSignIn>, IAuthorizationRequirement
{
    /// <summary>What the header of a refusal says, which the gateway passes on.</summary>
    public const string Refusal = "confirm";

    public static readonly TimeSpan Lasts = TimeSpan.FromMinutes(15);

    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, RecentSignIn requirement)
    {
        if (context.Resource is HttpContext http && (HttpMethods.IsGet(http.Request.Method) || HttpMethods.IsHead(http.Request.Method) || IsRecent(http, context.User)))
        {
            context.Succeed(requirement);
        }
        return Task.CompletedTask;
    }

    private static bool IsRecent(HttpContext http, ClaimsPrincipal user)
    {
        string? caller = http.ServiceCaller();
        if (caller is not (ServiceNames.Gateway or ServiceNames.Proxy))
        {
            // The MCP server for admins answers on its own computer only, and a program there cannot ask for a new sign-in.
            return true;
        }
        if (user.FindFirstValue(AuthClaims.SignedInAt) is not { } at)
        {
            // The account of a program never signs in. It does not come through the portal.
            return caller == ServiceNames.Proxy;
        }
        DateTimeOffset now = (http.RequestServices.GetService<TimeProvider>() ?? TimeProvider.System).GetUtcNow();
        return long.TryParse(at, NumberStyles.None, CultureInfo.InvariantCulture, out long seconds) && now - DateTimeOffset.FromUnixTimeSeconds(seconds) <= Lasts;
    }
}
