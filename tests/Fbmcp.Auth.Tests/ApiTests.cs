// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Fbmcp.Auth;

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
    public async Task The_portal_origin_may_call_the_api()
    {
        using HttpClient c = api.CreateClient();
        using HttpRequestMessage preflight = new(HttpMethod.Options, "/v1/me");
        preflight.Headers.Add("Origin", "https://portal.example");
        preflight.Headers.Add("Access-Control-Request-Method", "GET");
        using HttpResponseMessage r = await c.SendAsync(preflight);
        Assert.Equal(HttpStatusCode.NoContent, r.StatusCode);
        Assert.Equal("https://portal.example", r.Headers.GetValues("Access-Control-Allow-Origin").Single());
    }

    [Fact]
    public async Task Another_origin_gets_no_cors_headers()
    {
        using HttpClient c = api.ClientFor("bob", "viewer");
        using HttpRequestMessage get = new(HttpMethod.Get, "/v1/me");
        get.Headers.Add("Origin", "https://elsewhere.example");
        using HttpResponseMessage r = await c.SendAsync(get);
        Assert.False(r.Headers.Contains("Access-Control-Allow-Origin"));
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

    [Fact]
    public async Task Internal_calls_need_the_shared_secret()
    {
        using HttpClient anonymous = api.CreateClient();
        using HttpResponseMessage refused = await anonymous.PostAsJsonAsync("/internal/v1/introspect",
            new { token = TestAuth.Token("bob", ["viewer"], "fbmcp-c"), audience = "fbmcp-c" });
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/internal/v1/introspect")
        {
            Content = new StringContent("""{"token":"x","audience":"fbmcp-c"}""", System.Text.Encoding.UTF8, "application/json"),
        };
        request.Headers.Add(AuthApiClient.SecretHeader, "not-the-secret");
        using HttpResponseMessage bad = await anonymous.SendAsync(request);
        Assert.Equal(HttpStatusCode.Unauthorized, bad.StatusCode);
    }

    [Fact]
    public async Task Introspect_returns_the_user_and_stays_inactive_for_a_foreign_audience()
    {
        using HttpClient c = api.InternalClient();
        string token = TestAuth.Token("carol", ["operator"], "fbmcp-c");

        IntrospectResponse? good = await Post<IntrospectResponse>(c, "/internal/v1/introspect", new { token, audience = "fbmcp-c" });
        Assert.True(good!.Active);
        Assert.Equal("user-carol", good.UserId);
        Assert.Equal("carol", good.UserName);
        Assert.Equal(new[] { "operator" }, good.Roles);

        IntrospectResponse? wrong = await Post<IntrospectResponse>(c, "/internal/v1/introspect", new { token, audience = "fbmcp-mcp" });
        Assert.False(wrong!.Active);
    }

    [Fact]
    public async Task The_token_exchange_answers_with_the_new_token()
    {
        using HttpClient c = api.InternalClient();
        ExchangeResponse? answer = await Post<ExchangeResponse>(c, "/internal/v1/exchange",
            new { subjectToken = TestAuth.Token("alice", ["viewer"], "fbmcp-c"), audience = "fbmcp-mcp" });
        Assert.Equal("exchanged-for-fbmcp-mcp", answer!.AccessToken);
        Assert.Equal(300, answer.ExpiresIn);
    }

    [Fact]
    public async Task User_names_are_returned_for_the_ids_that_exist()
    {
        using HttpClient c = api.InternalClient();
        using HttpResponseMessage r = await c.PostAsJsonAsync("/internal/v1/users",
            new { ids = new[] { "user-alice", "user-nobody", "user-carol" } });
        UsersResponse? answer = await r.Content.ReadFromJsonAsync<UsersResponse>();
        Assert.Equal(new[] { "alice", "carol" }, answer!.Users.Select(u => u.Name).OrderBy(n => n, StringComparer.Ordinal));
    }

    [Fact]
    public async Task Service_account_token_resolves_client_name_and_workspace_scope()
    {
        using HttpClient internalClient = api.InternalClient();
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
