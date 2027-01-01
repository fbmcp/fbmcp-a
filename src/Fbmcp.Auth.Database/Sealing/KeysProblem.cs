// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using Fbmcp.Auth.Keys;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Fbmcp.Auth.Database;

/// <summary>Answers 503 while the key service is away, so that nobody takes missing names for an empty list.</summary>
internal sealed partial class KeysProblem(IProblemDetailsService problems, ILogger<KeysProblem> log) : IExceptionHandler
{
    public async ValueTask<bool> TryHandleAsync(HttpContext httpContext, Exception exception, CancellationToken cancellationToken)
    {
        for (Exception? e = exception; e is not null; e = e.InnerException)
        {
            if (e is CryptographicException)
            {
                LogUnreadable(log, exception);
                return false;
            }
            if (e is KeysUnavailableException)
            {
                LogAway(log, exception);
                httpContext.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                httpContext.Response.Headers.RetryAfter = "10";
                return await problems.TryWriteAsync(new ProblemDetailsContext
                {
                    HttpContext = httpContext,
                    ProblemDetails = { Status = StatusCodes.Status503ServiceUnavailable, Title = "Personal details cannot be opened at this moment. Try again in a minute." },
                }).ConfigureAwait(false);
            }
        }
        return false;
    }

    [LoggerMessage(1, LogLevel.Error, "The key service does not answer.")]
    private static partial void LogAway(ILogger log, Exception e);

    [LoggerMessage(2, LogLevel.Critical, "Something encrypted does not open.")]
    private static partial void LogUnreadable(ILogger log, Exception e);
}
