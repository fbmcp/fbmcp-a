// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Text;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace Fbmcp.Auth.Tests;

public sealed class KeycloakAdminClientTests
{
    private sealed class Keycloak : HttpMessageHandler
    {
        public string Form { get; private set; } = "";

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            bool signIn = request.Method == HttpMethod.Post;
            if (signIn) Form = await request.Content!.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(signIn ? """{"access_token":"t","expires_in":300}""" : """[{"id":"u1","username":"ann"}]""", Encoding.UTF8, "application/json"),
            };
        }
    }

    [Fact]
    public async Task The_admin_api_is_called_with_a_token_that_was_issued_for_it()
    {
        using var keycloak = new Keycloak();
        using var http = new HttpClient(keycloak) { BaseAddress = new Uri("http://kc.test/admin/realms/fbmcp/") };
        using var cache = new MemoryCache(new MemoryCacheOptions());
        var options = new KeycloakOptions { Authority = "http://kc.test/realms/fbmcp", ClientId = "fbmcp-a" };

        Assert.Equal("ann", Assert.Single(await new KeycloakAdminClient(new KeycloakAdminApi(http, Options.Create(options), cache), Options.Create(options)).SearchUsersAsync(null, 5, default)).UserName);
        Assert.Contains("scope=kc-admin-api", keycloak.Form, StringComparison.Ordinal);
    }
}
