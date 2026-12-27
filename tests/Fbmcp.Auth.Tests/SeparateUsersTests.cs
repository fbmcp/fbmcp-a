// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Http.Json;

namespace Fbmcp.Auth.Tests;

public class SeparateUsersTests(SeparateUsersFactory api) : IClassFixture<SeparateUsersFactory>
{
    [Fact]
    public async Task Only_staff_find_other_users()
    {
        using HttpClient viewer = api.ClientFor("bob", "viewer");
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.GetAsync("/v1/users?q=car")).StatusCode);
        using HttpClient staff = api.ClientFor("carol", "operator");
        Assert.NotEmpty((await staff.GetFromJsonAsync<UserDto[]>("/v1/users"))!);
    }

    [Fact]
    public async Task A_user_still_reads_who_they_are()
    {
        using HttpClient viewer = api.ClientFor("bob", "viewer");
        MeDto me = (await viewer.GetFromJsonAsync<MeDto>("/v1/me"))!;
        Assert.Equal("bob", me.UserName);
    }
}
