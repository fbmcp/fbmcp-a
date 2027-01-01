// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth;
using Fbmcp.Gateway.Sessions;
using Microsoft.AspNetCore.Diagnostics;

namespace Fbmcp.Gateway;

/// <summary>Tells the portal that somebody else does not answer, or that a body is too large, without saying more.</summary>
internal sealed partial class Problems(ILogger<Problems> log) : IExceptionHandler
{
    public async ValueTask<bool> TryHandleAsync(HttpContext httpContext, Exception exception, CancellationToken cancellationToken)
    {
        (int Status, string Text)? answer = exception switch
        {
            AuthServiceException or SignInServiceException => (StatusCodes.Status502BadGateway, "The sign-in service does not answer. Try again in a moment."),
            BadHttpRequestException bad => (bad.StatusCode, bad.StatusCode == StatusCodes.Status413PayloadTooLarge ? "This is too large." : "The request cannot be read."),
            _ => null,
        };
        if (answer is not { } known)
        {
            return false;
        }
        Failed(log, exception.Message);
        await TypedResults.Problem(known.Text, statusCode: known.Status).ExecuteAsync(httpContext).ConfigureAwait(false);
        return true;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Not answered: {Reason}")]
    private static partial void Failed(ILogger log, string reason);
}
