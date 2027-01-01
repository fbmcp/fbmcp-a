// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Fbmcp.Auth;

/// <summary>Writes one warning for every signed-in caller who is refused, with the permission that they lack.</summary>
internal sealed partial class RefusalLog(ILogger<RefusalLog> log) : IAuthorizationMiddlewareResultHandler
{
    /// <summary>Says to the portal why it was refused.</summary>
    private const string RefusedHeader = "X-Fbmcp-Refused";

    private readonly AuthorizationMiddlewareResultHandler _usual = new();

    public Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult authorizeResult)
    {
        string user = context.User.FindFirstValue(AuthClaims.Subject) ?? "-";
        if (authorizeResult.Forbidden && authorizeResult.AuthorizationFailure?.FailedRequirements.All(r => r is RecentSignIn) == true)
        {
            context.Response.Headers[RefusedHeader] = RecentSignIn.Refusal;
            TooLongAgo(context.Request.Method, context.Request.Path, user);
        }
        else if (authorizeResult.Forbidden)
        {
            IEnumerable<string?> needed = context.GetEndpoint()?.Metadata.GetOrderedMetadata<IAuthorizeData>().Select(a => a.Policy) ?? [];
            Refused(string.Join(", ", needed.Where(n => !string.IsNullOrEmpty(n)).Distinct()), context.Request.Method, context.Request.Path, user);
        }
        return _usual.HandleAsync(next, context, policy, authorizeResult);
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Refused until a new sign-in: {Method} {Path} user={User}")]
    private partial void TooLongAgo(string method, PathString path, string user);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Refused (needs {Permission}): {Method} {Path} user={User}")]
    private partial void Refused(string permission, string method, PathString path, string user);
}
