// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net.Http.Headers;
using Microsoft.AspNetCore.Http;

namespace Fbmcp.Auth;

/// <summary>Gives a token of the current user for another service, through fbmcp-a.</summary>
public interface IAuthTokenService
{
    /// <summary>Exchanges the caller's token for one with <paramref name="audience"/>.</summary>
    Task<string> ForAudienceAsync(string subjectToken, string audience, CancellationToken ct);
}

/// <summary>
/// Puts the current request's user token, exchanged for <c>audience</c>, on every call. A call made outside an
/// authenticated request fails instead of going out anonymous.
/// </summary>
public sealed class FbmcpAuthTokenHandler(IHttpContextAccessor accessor, AuthApiClient client, string audience) : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        string? subject = accessor.HttpContext is { } http ? AuthTokens.Bearer(http.Request) : null;
        if (subject is null)
        {
            throw new AuthServiceException("No signed-in user on this request.");
        }
        string token = await client.ExchangeAsync(subject, audience, cancellationToken).ConfigureAwait(false);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>Hands <see cref="AuthApiClient.ExchangeAsync"/> to fbmcp-assist's tools.</summary>
internal sealed class AuthTokenService(AuthApiClient client) : IAuthTokenService
{
    public Task<string> ForAudienceAsync(string subjectToken, string audience, CancellationToken ct) =>
        client.ExchangeAsync(subjectToken, audience, ct);
}
