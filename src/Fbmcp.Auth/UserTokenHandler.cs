// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace Fbmcp.Auth;

/// <summary>
/// Signs a user in to fbmcp-a's own calls. A service may only pass on a token that is meant for that service.
/// </summary>
internal sealed partial class UserTokenHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder, LiveTokens tokens)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "FbmcpUser";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (AuthTokens.Bearer(Request) is not { } token || Rights.Of(Context) is not { } rights)
        {
            return AuthenticateResult.NoResult();
        }
        AuthUser? user;
        try
        {
            user = await tokens.CheckAsync(token, rights.Audience, Context.RequestAborted).ConfigureAwait(false);
        }
        catch (AuthBackendException e)
        {
            Unavailable(Logger, e.Message);
            return AuthenticateResult.Fail("Keycloak is unavailable");
        }
        if (user is null)
        {
            return AuthenticateResult.Fail("unknown, expired or foreign token");
        }
        var identity = new ClaimsIdentity(
            [
                new Claim(AuthClaims.Subject, user.UserId),
                new Claim(AuthClaims.UserName, user.UserName),
                .. user.SignedInAt is { } at ? [new Claim(AuthClaims.SignedInAt, at.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture))] : Array.Empty<Claim>(),
                .. user.Roles.Select(r => new Claim(AuthClaims.Role, r)),
                .. (user.Workspaces ?? []).Select(w => new Claim(AuthClaims.Workspace, w)),
            ],
            SchemeName, AuthClaims.UserName, AuthClaims.Role);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName));
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "A token could not be checked: {Reason}")]
    private static partial void Unavailable(ILogger logger, string reason);
}
