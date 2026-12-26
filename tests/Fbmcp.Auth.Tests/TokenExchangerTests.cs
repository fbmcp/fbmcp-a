// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Text;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace Fbmcp.Auth.Tests;

/// <summary>What fbmcp-a asks Keycloak for when it exchanges a user's token.</summary>
public class TokenExchangerTests
{
    private sealed class Keycloak : HttpMessageHandler
    {
        public string Form { get; private set; } = "";

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Form = await request.Content!.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"access_token":"next","expires_in":300}""", Encoding.UTF8, "application/json"),
            };
        }
    }

    [Theory]
    [InlineData("fbmcp-crud", "audience=fbmcp-crud,audience=fbmcp-a")]
    [InlineData("fbmcp-a", "audience=fbmcp-a")]
    public async Task The_client_that_holds_the_roles_is_asked_for_too_so_the_token_keeps_them(string audience, string expected)
    {
        using var keycloak = new Keycloak();
        using var http = new HttpClient(keycloak);
        using var cache = new MemoryCache(new MemoryCacheOptions());
        var exchanger = new TokenExchanger(http, Options.Create(new KeycloakOptions { Authority = "http://kc.test/realms/fbmcp", ClientSecret = "s" }), cache);

        (string token, _) = await exchanger.ExchangeAsync("user-token", audience, CancellationToken.None);

        Assert.Equal("next", token);
        Assert.Equal(expected, string.Join(',', keycloak.Form.Split('&').Where(f => f.StartsWith("audience=", StringComparison.Ordinal))));
    }
}
