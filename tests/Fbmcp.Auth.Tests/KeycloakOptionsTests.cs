// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

namespace Fbmcp.Auth.Tests;

public class KeycloakOptionsTests
{
    [Theory]
    [InlineData("http://keycloak:8080/admin/realms/fbmcp")]
    [InlineData("http://keycloak:8080/admin/realms/fbmcp/")]
    [InlineData(null)]
    public void A_path_added_to_the_admin_address_keeps_the_realm(string? adminUrl)
    {
        var o = new KeycloakOptions { Authority = "http://keycloak:8080/realms/fbmcp", AdminUrl = adminUrl };
        Assert.Equal("http://keycloak:8080/admin/realms/fbmcp/users?max=20", new Uri(o.ResolvedAdminUrl(), "users?max=20").AbsoluteUri);
    }
}
