// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth;

namespace Fbmcp.Auth.Tests;

public class RoleTests
{
    [Fact]
    public void Each_role_includes_the_weaker_ones()
    {
        Assert.Equal(["member"], AuthRoles.Implied(AuthRoles.Member));
        Assert.Equal(["member", "viewer"], AuthRoles.Implied(AuthRoles.Viewer));
        Assert.Equal(["member", "viewer", "operator"], AuthRoles.Implied(AuthRoles.Operator));
        Assert.Equal(["member", "viewer", "operator", "admin"], AuthRoles.Implied(AuthRoles.Admin));
        Assert.Empty(AuthRoles.Implied("superuser"));
    }

    [Fact]
    public void The_strongest_and_the_weakest_role_name_the_same_access()
    {
        Assert.Equal(AuthRoles.Admin, AuthRoles.Strongest(["viewer", "admin"]));
        Assert.Equal(AuthRoles.Viewer, AuthRoles.Strongest(["viewer", "member"]));
        Assert.Equal(AuthRoles.Operator, AuthRoles.Strongest(["viewer", "operator"]));
        Assert.Null(AuthRoles.Strongest(["nobody"]));
        Assert.Equal(AuthRoles.Operator, AuthRoles.Weakest(["viewer", "operator"]));
        Assert.Null(AuthRoles.Weakest(["viewer", "superuser"]));
    }

    [Fact]
    public void Roles_are_read_from_the_roles_client_only()
    {
        const string access = """{"fbmcp-a":{"roles":["admin"]},"fbmcp-c":{"roles":["viewer"]}}""";
        Assert.Equal(["admin"], KeycloakRoles.Of(access, "fbmcp-a"));
        Assert.Equal(["viewer"], KeycloakRoles.Of(access, "fbmcp-c"));
        Assert.Empty(KeycloakRoles.Of(null, "fbmcp-a"));
        Assert.Empty(KeycloakRoles.Of("""{"fbmcp-a":{"roles":["root"]}}""", "fbmcp-a"));
        Assert.Empty(KeycloakRoles.Of("not json", "fbmcp-a"));
    }
}
