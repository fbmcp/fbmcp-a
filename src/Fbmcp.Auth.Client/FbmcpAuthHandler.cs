// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fbmcp.Auth;

/// <summary>
/// The module's authentication scheme: the bearer token is checked by fbmcp-a, and the answer becomes the request's
/// identity (subject, name and one <c>role</c> claim per role). Unknown, expired or foreign tokens get a 401.
/// </summary>
internal sealed partial class FbmcpAuthHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    AuthApiClient client)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "FbmcpAuth";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        string? token = AuthTokens.Bearer(Request);
        if (string.IsNullOrEmpty(token))
        {
            return AuthenticateResult.NoResult();
        }
        AuthUser? user;
        try
        {
            user = await client.IntrospectAsync(token, Context.RequestAborted);
        }
        catch (AuthServiceException e)
        {
            Unavailable(Logger, e.Message);
            return AuthenticateResult.Fail("the auth service is unavailable");
        }
        if (user is null)
        {
            return AuthenticateResult.Fail("unknown, expired or foreign token");
        }
        List<Claim> claims =
        [
            new(AuthClaims.Subject, user.UserId),
            new(AuthClaims.UserName, user.UserName),
        ];
        foreach (string role in user.Roles.Distinct(StringComparer.Ordinal))
        {
            claims.Add(new Claim(AuthClaims.Role, role));
        }
        if (user.Workspaces is { Count: > 0 })
        {
            foreach (string ws in user.Workspaces.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                claims.Add(new Claim(AuthClaims.Workspace, ws));
            }
        }
        var identity = new ClaimsIdentity(claims, SchemeName, AuthClaims.UserName, AuthClaims.Role);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName));
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "fbmcp-a could not check a token: {Reason}")]
    private static partial void Unavailable(ILogger logger, string reason);

}

/// <summary>The bearer token of a request, when a module needs to pass it on.</summary>
public static class AuthTokens
{
    public static string? Bearer(HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        string header = request.Headers.Authorization.ToString();
        const string prefix = "Bearer ";
        return header.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && header.Length > prefix.Length
            ? header[prefix.Length..].Trim()
            : null;
    }
}
