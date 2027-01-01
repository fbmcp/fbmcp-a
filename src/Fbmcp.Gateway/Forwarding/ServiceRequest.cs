// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Http.Headers;
using Fbmcp.Gateway.Requests;
using Fbmcp.Gateway.Sessions;
using Yarp.ReverseProxy.Forwarder;

namespace Fbmcp.Gateway.Forwarding;

/// <summary>
/// What a service gets from a browser's request, and the browser from the service's answer. Only the listed headers go in, so a
/// browser cannot claim an address, a caller or a token.
/// </summary>
internal sealed class ServiceRequest(PathString path, string token, SessionStore sessions, OpenSession session) : HttpTransformer
{
    private static readonly string[] Passed =
        ["Accept", "Accept-Encoding", "Accept-Language", "Content-Type", "Content-Length", "If-Match", "If-None-Match", "Last-Event-ID"];

    private static readonly string[] Dropped =
        ["Set-Cookie", "Server", "WWW-Authenticate", "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Access-Control-Expose-Headers", "Cache-Control",
         Refusal.RuleHeader, Refusal.TimeHeader, "X-Request-Id", "Content-Security-Policy", "X-Content-Type-Options"];

    public override ValueTask TransformRequestAsync(HttpContext httpContext, HttpRequestMessage proxyRequest, string destinationPrefix, CancellationToken cancellationToken)
    {
        foreach (string name in Passed)
        {
            if (httpContext.Request.Headers.TryGetValue(name, out Microsoft.Extensions.Primitives.StringValues values)
                && !proxyRequest.Headers.TryAddWithoutValidation(name, (IEnumerable<string?>)values))
            {
                proxyRequest.Content?.Headers.TryAddWithoutValidation(name, (IEnumerable<string?>)values);
            }
        }
        proxyRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (httpContext.Connection.RemoteIpAddress is { } address)
        {
            proxyRequest.Headers.TryAddWithoutValidation("X-Forwarded-For", address.ToString());
        }
        proxyRequest.RequestUri = RequestUtilities.MakeDestinationAddress(destinationPrefix, path, httpContext.Request.QueryString);
        return ValueTask.CompletedTask;
    }

    public override async ValueTask<bool> TransformResponseAsync(HttpContext httpContext, HttpResponseMessage? proxyResponse, CancellationToken cancellationToken)
    {
        if (proxyResponse is null)
        {
            return false;
        }
        // The service asked and got the answer that the token counts no more. That ends the session here too.
        if (proxyResponse.StatusCode == HttpStatusCode.Unauthorized && !await sessions.CountsAsync(session, cancellationToken).ConfigureAwait(false))
        {
            await httpContext.RefuseAsync(Rules.SignedOut).ConfigureAwait(false);
            return false;
        }
        if (proxyResponse.StatusCode == HttpStatusCode.Forbidden && proxyResponse.Headers.TryGetValues(Refusal.RuleHeader, out IEnumerable<string>? rule) && rule.Contains(Rules.Confirm))
        {
            await httpContext.RefuseAsync(Rules.Confirm).ConfigureAwait(false);
            return false;
        }
        string requestId = httpContext.Response.Headers["X-Request-Id"].ToString();
        foreach (string name in Dropped)
        {
            proxyResponse.Headers.Remove(name);
        }
        await base.TransformResponseAsync(httpContext, proxyResponse, cancellationToken).ConfigureAwait(false);
        // The answers are on the portal's own origin: none of them may ever act as one of its pages.
        IHeaderDictionary headers = httpContext.Response.Headers;
        headers["X-Request-Id"] = requestId;
        headers.CacheControl = "no-store";
        headers.ContentSecurityPolicy = "default-src 'none'; frame-ancestors 'none'; sandbox";
        headers.XContentTypeOptions = "nosniff";
        return true;
    }
}
