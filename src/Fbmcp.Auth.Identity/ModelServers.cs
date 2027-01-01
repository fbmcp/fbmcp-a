// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;

namespace Fbmcp.Auth.Identity;

/// <summary>
/// The way to language models. A name without a dot, such as <c>https://reviews-sort:8443</c>, is a service of this
/// installation: both sides show their certificates. Every other address is somebody else's server, which proves itself as
/// any website does and learns nothing about us.
/// </summary>
internal sealed class ModelServers(ServiceIdentity identity) : HttpMessageHandler
{
    private readonly HttpMessageInvoker _others = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false });
    private readonly ConcurrentDictionary<string, HttpMessageInvoker> _ours = new(StringComparer.Ordinal);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        string host = request.RequestUri?.IdnHost ?? "";
        HttpMessageInvoker way = IsOurs(host) ? _ours.GetOrAdd(host, h => new HttpMessageInvoker(identity.HandlerTo(h))) : _others;
        return way.SendAsync(request, cancellationToken);
    }

    internal static bool IsOurs(string host) => host.Length > 0 && host != "localhost" && !host.Contains('.', StringComparison.Ordinal) && !host.Contains(':', StringComparison.Ordinal);

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _others.Dispose();
            foreach (HttpMessageInvoker way in _ours.Values)
            {
                way.Dispose();
            }
        }
        base.Dispose(disposing);
    }
}
