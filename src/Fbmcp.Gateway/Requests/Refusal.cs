// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

namespace Fbmcp.Gateway.Requests;

/// <summary>Why a request is refused. The portal reads the name, and the log has it.</summary>
internal static class Rules
{
    /// <summary>There is no session, or none any more: the user signs in again.</summary>
    public const string SignedOut = "signed-out";

    /// <summary>The browser's key did not sign this request.</summary>
    public const string Signature = "signature";

    /// <summary>The browser's clock is wrong. The answer has the right time.</summary>
    public const string Clock = "clock";

    /// <summary>The request was sent before.</summary>
    public const string Repeated = "repeated";

    /// <summary>Another site sent it.</summary>
    public const string OtherSite = "other-site";

    /// <summary>A service wants a sign-in that is not long ago before it changes this.</summary>
    public const string Confirm = "confirm";

    /// <summary>Too many requests.</summary>
    public const string TooMany = "too-many";

    /// <summary>The gateway works on as many requests as it can.</summary>
    public const string Busy = "busy";
}

internal static partial class Refusal
{
    public const string RuleHeader = "X-Fbmcp-Refused";
    public const string TimeHeader = "X-Fbmcp-Time";

    /// <summary>Refuses a request and says why, in the answer and in the log.</summary>
    public static Task RefuseAsync(this HttpContext http, string rule)
    {
        Refused(http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Fbmcp.Gateway.Refusals"), rule, http.Request.Method, http.Request.Path);
        http.Response.Headers[RuleHeader] = rule;
        int status = rule switch
        {
            Rules.TooMany => StatusCodes.Status429TooManyRequests,
            Rules.Busy => StatusCodes.Status503ServiceUnavailable,
            Rules.OtherSite or Rules.Confirm => StatusCodes.Status403Forbidden,
            _ => StatusCodes.Status401Unauthorized,
        };
        if (rule is Rules.TooMany or Rules.Busy)
        {
            http.Response.Headers.RetryAfter = rule == Rules.Busy ? "2" : "10";
        }
        return TypedResults.Problem(
            rule switch
            {
                Rules.TooMany => "Too many requests. Wait a moment and try again.",
                Rules.Busy => "The portal is very busy. Try again in a moment.",
                Rules.SignedOut => "You are signed out.",
                Rules.Confirm => "Sign in again before you change this.",
                _ => "The request was refused.",
            },
            statusCode: status).ExecuteAsync(http);
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Refused ({Rule}): {Method} {Path}")]
    private static partial void Refused(ILogger log, string rule, string method, string path);
}
