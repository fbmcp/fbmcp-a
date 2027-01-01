// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Fbmcp.Auth;
using Fbmcp.Auth.Identity;

namespace Fbmcp.Auth.Tests;

public class ApiTests(ApiFactory api) : IClassFixture<ApiFactory>
{
    [Fact]
    public async Task Me_returns_the_user_and_their_roles()
    {
        using HttpClient c = api.ClientFor("bob", "viewer", "operator");
        MeDto? me = await c.GetFromJsonAsync<MeDto>("/v1/me");
        Assert.NotNull(me);
        Assert.Equal("user-bob", me.UserId);
        Assert.Equal("bob", me.UserName);
        Assert.Equal(new[] { "operator", "viewer" }, me.Roles.OrderBy(r => r, StringComparer.Ordinal));
    }

    [Fact]
    public async Task Anonymous_calls_are_refused()
    {
        using HttpClient c = api.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await c.GetAsync("/v1/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await c.GetAsync("/v1/users")).StatusCode);
    }

    [Fact]
    public async Task A_token_for_another_realm_is_not_a_fbmcp_token()
    {
        using HttpClient c = api.CreateClient();
        c.DefaultRequestHeaders.Add("Authorization", "Bearer " + TestAuth.Token("alice", ["admin"], "fbmcp-other"));
        Assert.Equal(HttpStatusCode.Unauthorized, (await c.GetAsync("/v1/me")).StatusCode);
    }

    [Fact]
    public async Task Users_are_searched_by_name()
    {
        using HttpClient c = api.PortalClient("viewer");
        UserDto[]? all = await c.GetFromJsonAsync<UserDto[]>("/v1/users");
        Assert.Contains(all!, u => u.Name == "alice");
        UserDto[]? one = await c.GetFromJsonAsync<UserDto[]>("/v1/users?q=car");
        Assert.Equal("carol", Assert.Single(one!).Name);
    }

    [Fact]
    public async Task An_admin_reads_and_sets_roles_but_a_viewer_does_not()
    {
        using HttpClient admin = api.PortalClient("admin");
        using HttpClient viewer = api.PortalClient("viewer");

        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.GetAsync("/v1/users/user-dave/roles")).StatusCode);

        string[]? before = await admin.GetFromJsonAsync<string[]>("/v1/users/user-dave/roles");
        Assert.Equal(new[] { "viewer" }, before);

        using HttpResponseMessage put = await admin.PutAsJsonAsync("/v1/users/user-dave/roles", new { roles = new[] { "operator" } });
        Assert.Equal(HttpStatusCode.OK, put.StatusCode);
        string[]? after = await admin.GetFromJsonAsync<string[]>("/v1/users/user-dave/roles");
        Assert.Equal(new[] { "operator" }, after);
    }

    [Fact]
    public async Task An_unknown_role_is_a_field_error()
    {
        using HttpClient admin = api.PortalClient("admin");
        using HttpResponseMessage r = await admin.PutAsJsonAsync("/v1/users/user-bob/roles", new { roles = new[] { "superuser" } });
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        string body = await r.Content.ReadAsStringAsync();
        Assert.Contains("superuser", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_unknown_user_is_not_found()
    {
        using HttpClient admin = api.PortalClient("admin");
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync("/v1/users/user-nobody/roles")).StatusCode);
    }

    [Theory]
    [InlineData(ServiceNames.Proxy, HttpStatusCode.Forbidden)]
    [InlineData(ServiceNames.Ml, HttpStatusCode.Forbidden)]
    [InlineData(TestCaller.Local, HttpStatusCode.Forbidden)]
    [InlineData(ServiceNames.Houses, HttpStatusCode.Forbidden)]
    [InlineData(ServiceNames.Core, HttpStatusCode.OK)]
    public async Task A_service_asks_only_about_tokens_that_are_for_it(string caller, HttpStatusCode expected)
    {
        using HttpClient c = api.Service(caller);
        using HttpResponseMessage r = await c.PostAsJsonAsync("/internal/v1/introspect",
            new { token = TestAuth.Token("bob", ["viewer"], "fbmcp-c"), audience = "fbmcp-c" });
        Assert.Equal(expected, r.StatusCode);
    }

    [Fact]
    public async Task A_token_says_whose_it_is_until_its_session_ends()
    {
        using HttpClient c = api.Service(ServiceNames.Core);
        string token = TestAuth.Token("carol", ["operator"], "fbmcp-c");
        var question = new { token, audience = "fbmcp-c" };

        IntrospectResponse? good = await Post<IntrospectResponse>(c, "/internal/v1/introspect", question);
        Assert.True(good!.Active);
        Assert.Equal("user-carol", good.UserId);
        Assert.Equal("carol", good.UserName);
        Assert.Equal(new[] { "operator" }, good.Roles);

        api.State.Changed[token] = new TokenState([AuthRoles.Viewer]);
        Assert.Empty((await Post<IntrospectResponse>(c, "/internal/v1/introspect", question))!.Roles!);

        api.State.Changed[token] = null;
        Assert.False((await Post<IntrospectResponse>(c, "/internal/v1/introspect", question))!.Active);
    }

    [Fact]
    public async Task A_user_who_was_removed_is_refused_at_once()
    {
        using HttpClient c = api.ClientFor("bob", "viewer");
        Assert.Equal(HttpStatusCode.OK, (await c.GetAsync("/v1/me")).StatusCode);
        api.State.Changed[c.DefaultRequestHeaders.Authorization!.Parameter!] = null;
        Assert.Equal(HttpStatusCode.Unauthorized, (await c.GetAsync("/v1/me")).StatusCode);
    }

    [Theory]
    [InlineData(ServiceNames.Gateway, "fbmcp-a", "fbmcp-crud", HttpStatusCode.OK)]
    [InlineData(ServiceNames.Assist, "fbmcp-assist", "fbmcp-mcp", HttpStatusCode.OK)]
    [InlineData(ServiceNames.Assist, "fbmcp-assist", "fbmcp-crud", HttpStatusCode.Forbidden)] // Not its right.
    [InlineData(ServiceNames.Assist, "fbmcp-c", "fbmcp-mcp", HttpStatusCode.Forbidden)] // A token for another service.
    [InlineData(ServiceNames.Houses, "fbmcp-crud", "fbmcp-c", HttpStatusCode.Forbidden)]
    public async Task A_service_exchanges_only_its_own_tokens_and_only_for_the_services_it_calls(
        string caller, string audience, string wanted, HttpStatusCode expected)
    {
        using HttpClient c = api.Service(caller);
        using HttpResponseMessage r = await c.PostAsJsonAsync("/internal/v1/exchange",
            new { subjectToken = TestAuth.Token("alice", ["viewer"], audience), audience = wanted });
        Assert.Equal(expected, r.StatusCode);
        if (expected == HttpStatusCode.OK)
        {
            Assert.Equal(new ExchangeResponse($"exchanged-for-{wanted}", 300), await r.Content.ReadFromJsonAsync<ExchangeResponse>());
        }
    }

    [Fact]
    public async Task Only_the_gateway_ends_sessions_and_only_the_users_own()
    {
        var mine = new { userId = "user-alice", sessionId = "session-1" };
        using HttpClient gateway = api.Service(ServiceNames.Gateway);
        Assert.True((await Post<EndSessionResponse>(gateway, "/internal/v1/sessions/end", mine))!.Found);
        Assert.False((await Post<EndSessionResponse>(gateway, "/internal/v1/sessions/end", new { userId = "user-bob", mine.sessionId }))!.Found);
        using HttpClient other = api.Service(ServiceNames.Core);
        Assert.Equal(HttpStatusCode.Forbidden, (await other.PostAsJsonAsync("/internal/v1/sessions/end", mine)).StatusCode);
    }

    [Fact]
    public async Task User_names_are_returned_for_the_ids_that_exist()
    {
        using HttpClient c = api.Service(ServiceNames.Core);
        using HttpResponseMessage r = await c.PostAsJsonAsync("/internal/v1/users",
            new { ids = new[] { "user-alice", "user-nobody", "user-carol" } });
        UsersResponse? answer = await r.Content.ReadFromJsonAsync<UsersResponse>();
        Assert.Equal(new[] { "alice", "carol" }, answer!.Users.Select(u => u.Name).OrderBy(n => n, StringComparer.Ordinal));
    }

    [Fact]
    public async Task Service_account_token_resolves_client_name_and_workspace_scope()
    {
        using HttpClient internalClient = api.Service(ServiceNames.Core);
        string token = TestAuth.Token("sa-headless", ["operator"], "fbmcp-c", clientId: "fbmcp-headless", workspaces: ["payments", "terminals"]);
        IntrospectResponse? answer = await Post<IntrospectResponse>(internalClient, "/internal/v1/introspect", new { token, audience = "fbmcp-c" });

        Assert.NotNull(answer);
        Assert.True(answer.Active);
        Assert.Equal("fbmcp-headless", answer.UserName);
        Assert.Equal(new[] { "operator" }, answer.Roles);
        Assert.Equal(new[] { "payments", "terminals" }, answer.Workspaces);
    }

    [Fact]
    public async Task Service_accounts_endpoint_is_admin_only()
    {
        using HttpClient viewer = api.PortalClient("viewer");
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.GetAsync("/v1/clients/service-accounts")).StatusCode);

        using HttpClient admin = api.PortalClient("admin");
        ServiceAccountDto[]? accounts = await admin.GetFromJsonAsync<ServiceAccountDto[]>("/v1/clients/service-accounts");
        Assert.NotNull(accounts);
        ServiceAccountDto sa = Assert.Single(accounts);
        Assert.Equal("fbmcp-headless", sa.ClientId);
        Assert.Equal(new[] { "operator" }, sa.Roles);
    }

    [Fact]
    public async Task Openapi_document_is_current()
    {
        using HttpClient c = api.PortalClient("admin");
        string served = Normalize(await c.GetStringAsync("/openapi/v1.json"));
        string path = Path.Combine(RepoRoot(), "docs", "api", "auth.openapi.json");
        if (Environment.GetEnvironmentVariable("FBMCPA_UPDATE_OPENAPI") == "1")
        {
            File.WriteAllText(path, served);
            return;
        }
        Assert.True(File.Exists(path), "docs/api/auth.openapi.json is missing; run the tests with FBMCPA_UPDATE_OPENAPI=1");
        Assert.True(Normalize(File.ReadAllText(path)) == served, "docs/api/auth.openapi.json is stale; run the tests with FBMCPA_UPDATE_OPENAPI=1");
    }

    private static async Task<T?> Post<T>(HttpClient c, string path, object body)
    {
        using HttpResponseMessage r = await c.PostAsJsonAsync(path, body);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        return await r.Content.ReadFromJsonAsync<T>();
    }

    private static string Normalize(string json) =>
        JsonNode.Parse(json)!.ToJsonString(new JsonSerializerOptions { WriteIndented = true }).ReplaceLineEndings("\n") + "\n";

    private static string RepoRoot()
    {
        DirectoryInfo? d = new(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "fbmcp-a.slnx")))
        {
            d = d.Parent;
        }
        return d!.FullName;
    }
}
