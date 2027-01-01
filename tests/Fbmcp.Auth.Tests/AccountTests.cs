// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using Fbmcp.Auth.Identity;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fbmcp.Auth.Tests;

/// <summary>What fbmcp-accounts may do with accounts at Keycloak.</summary>
public sealed class AccountTests(ApiFactory api) : IClassFixture<ApiFactory>
{
    private static readonly string[] Calls = ["find", "read", "create", "remove-unfinished", "close", "remove-closed", "reset-factor", "events"];

    [Fact]
    public async Task Only_the_accounts_service_makes_and_changes_accounts()
    {
        foreach (string caller in Rights.Callers)
        {
            using HttpClient c = api.Service(caller);
            foreach (string call in Calls)
            {
                using HttpResponseMessage r = await c.PostAsJsonAsync("/internal/v1/accounts/" + call, new { userId = "ann" });
                Assert.Equal(caller != ServiceNames.Accounts ? HttpStatusCode.Forbidden : call == "find" ? HttpStatusCode.NoContent : HttpStatusCode.OK, r.StatusCode);
            }
        }
        using HttpClient accounts = api.Service(ServiceNames.Accounts);
        Assert.Equal(HttpStatusCode.NoContent, (await accounts.PostAsJsonAsync("/internal/v1/accounts/find", new { email = "nobody@mail.test" })).StatusCode);
        Assert.Contains("with-passkey", await (await accounts.PostAsJsonAsync("/internal/v1/accounts/create", new { email = "a@mail.test", factor = "passkey" })).Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Forbidden, (await accounts.PostAsJsonAsync("/internal/v1/users", new { ids = new[] { "user-bob" } })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await accounts.PostAsJsonAsync("/internal/v1/sessions/end", new { userId = "user-alice", sessionId = "session-1" })).StatusCode);
    }

    private static async Task<string> AskAsync(HttpClient c, string what, string? token, HttpStatusCode expected = HttpStatusCode.OK)
    {
        using HttpResponseMessage r = await c.PostAsJsonAsync("/internal/v1/own/" + what, new { token });
        Assert.Equal(expected, r.StatusCode);
        return await r.Content.ReadAsStringAsync();
    }

    [Fact]
    public async Task Only_the_houses_service_learns_the_address_of_the_user_it_works_for()
    {
        string token = TestAuth.Token("bob", ["viewer"], "fbmcp-crud");
        foreach (string caller in Rights.Callers.Where(c => c != ServiceNames.Houses))
        {
            using HttpClient c = api.Service(caller);
            await AskAsync(c, "email", token, HttpStatusCode.Forbidden);
            await AskAsync(c, "become-owner", token, HttpStatusCode.Forbidden);
        }
        using HttpClient houses = api.Service(ServiceNames.Houses);
        Assert.Equal("{\"email\":\"bob@mail.test\"}", await AskAsync(houses, "email", token));
        // Carol never confirmed hers.
        Assert.Equal("{\"email\":null}", await AskAsync(houses, "email", TestAuth.Token("carol", ["viewer"], "fbmcp-crud")));
        // A token for another service, one that ended, none.
        string ended = TestAuth.Token("bob", ["viewer"], "fbmcp-crud", workspaces: ["ended"]);
        api.State.Changed[ended] = null;
        foreach (string? bad in new[] { TestAuth.Token("bob", ["viewer"], "fbmcp-a"), ended, "x", null })
        {
            await AskAsync(houses, "email", bad, HttpStatusCode.Forbidden);
            await AskAsync(houses, "become-owner", bad, HttpStatusCode.Forbidden);
        }
    }

    [Fact]
    public async Task Someone_invited_becomes_an_owner_and_nobody_gets_more_than_that()
    {
        IKeycloakAdmin admin = api.Services.GetRequiredService<IKeycloakAdmin>();
        using HttpClient houses = api.Service(ServiceNames.Houses);
        async Task<IReadOnlyList<string>> AfterAsync(string user, params string[] before)
        {
            await admin.SetRolesAsync("user-" + user, before, default);
            await AskAsync(houses, "become-owner", TestAuth.Token(user, before, "fbmcp-crud"));
            return await admin.RolesAsync("user-" + user, default);
        }
        // The first role stays, because the present token names only that one.
        Assert.Equal(["member", "viewer"], await AfterAsync("erin", "member"));
        Assert.Equal(["viewer"], await AfterAsync("erin", "viewer"));
        Assert.Equal(["admin"], await AfterAsync("erin", "admin"));
        Assert.Empty(await AfterAsync("erin"));
    }

    /// <summary>Keycloak's admin API, with one user.</summary>
    private sealed class Keycloak(string credentials, bool enabled = true) : HttpMessageHandler
    {
        public ConcurrentQueue<string> Changes { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string path = request.RequestUri!.PathAndQuery, answer = path switch
            {
                _ when path.EndsWith("/token", StringComparison.Ordinal) => """{"access_token":"t","expires_in":300}""",
                _ when path.EndsWith("/credentials", StringComparison.Ordinal) => credentials,
                _ when path.Contains("/users?", StringComparison.Ordinal) => """[{"id":"u1","email":"ann@mail.test"}]""",
                _ when path.EndsWith("/users/u1", StringComparison.Ordinal) => enabled ? """{"id":"u1","email":"ann@mail.test"}""" : """{"id":"u1","email":"ann@mail.test","enabled":false}""",
                _ when path.EndsWith("/events?user=u1&first=500&max=500", StringComparison.Ordinal) => "[]",
                _ when path.EndsWith("/events?user=u1&first=0&max=500", StringComparison.Ordinal) =>
                    """[{"time":1798797600000,"type":"LOGIN_ERROR","ipAddress":"203.0.113.7","error":"invalid_user_credentials","details":{"username":"ann@mail.test"}},{"time":1798797500000,"type":"LOGOUT"}]""",
                _ => "",
            };
            if (request.Method != HttpMethod.Get && !path.EndsWith("/token", StringComparison.Ordinal))
            {
                Changes.Enqueue($"{request.Method} {path["/admin/realms/fbmcp/".Length..]} {(request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken))}".Trim());
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(answer, Encoding.UTF8, "application/json") };
        }
    }

    private sealed class Roles(string role) : IKeycloakAdmin
    {
        public ConcurrentQueue<string> Given { get; } = new();
        public Task<IReadOnlyList<string>> RolesAsync(string userId, CancellationToken ct) => Task.FromResult<IReadOnlyList<string>>([role]);

        public Task SetRolesAsync(string userId, IReadOnlyCollection<string> roles, CancellationToken ct)
        {
            Given.Enqueue(userId + " " + string.Join(",", roles));
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<AuthUserName>> SearchUsersAsync(string? query, int max, CancellationToken ct) => throw new NotSupportedException();
        public Task<IReadOnlyList<AuthUserName>> UserNamesAsync(IReadOnlyCollection<string> ids, CancellationToken ct) => throw new NotSupportedException();
        public Task<string?> VerifiedEmailAsync(string userId, CancellationToken ct) => throw new NotSupportedException();
        public Task<bool> EndSessionAsync(string userId, string sessionId, CancellationToken ct) => throw new NotSupportedException();
        public Task<IReadOnlyList<ServiceAccountDto>> ListServiceAccountsAsync(CancellationToken ct) => throw new NotSupportedException();
    }

    private const string Whole = """[{"id":"p","type":"password"},{"id":"o","type":"otp"},{"id":"k","type":"webauthn"},{"id":"r","type":"recovery-authn-codes"}]""";

    private static async Task<(T Result, string[] Changes, string[] Given)> WithAsync<T>(string credentials, string role, Func<KeycloakAccounts, Task<T>> ask, bool enabled = true)
    {
        using var keycloak = new Keycloak(credentials, enabled);
        using var http = new HttpClient(keycloak) { BaseAddress = new Uri("http://kc.test/admin/realms/fbmcp/") };
        using var cache = new MemoryCache(new MemoryCacheOptions());
        IOptions<KeycloakOptions> options = Options.Create(new KeycloakOptions { Authority = "http://kc.test/realms/fbmcp" });
        var roles = new Roles(role);
        return (await ask(new KeycloakAccounts(new KeycloakAdminApi(http, options, cache), roles, options)), [.. keycloak.Changes], [.. roles.Given]);
    }

    [Fact]
    public async Task A_new_account_is_a_viewer_who_sets_up_everything_through_the_link()
    {
        (string id, string[] changes, string[] given) = await WithAsync("[]", "viewer", a => a.CreateAsync("ann@mail.test", true, false, default));
        Assert.Equal("u1", id);
        Assert.Equal(["u1 viewer"], given);
        Assert.Equal(["u1 member"], (await WithAsync("[]", "viewer", a => a.CreateAsync("ann@mail.test", true, true, default))).Given);
        Assert.Equal(
        [
            """POST users {"username":"ann@mail.test","email":"ann@mail.test","enabled":true,"emailVerified":false,"requiredActions":["webauthn-register","CONFIGURE_RECOVERY_AUTHN_CODES","UPDATE_PASSWORD"]}""",
            """PUT users/u1/execute-actions-email?client_id=fbmcp-gateway&lifespan=86400 ["VERIFY_EMAIL","webauthn-register","CONFIGURE_RECOVERY_AUTHN_CODES","UPDATE_PASSWORD"]""",
        ], changes);
    }

    [Fact]
    public async Task Only_an_account_without_a_password_is_removed()
    {
        Assert.Equal((true, 1), Short(await WithAsync("""[{"id":"o","type":"otp"}]""", "viewer", a => a.RemoveUnfinishedAsync("u1", default))));
        Assert.Equal((false, 0), Short(await WithAsync(Whole, "viewer", a => a.RemoveUnfinishedAsync("u1", default))));
        Assert.Equal((false, 0), Short(await WithAsync("[]", "admin", a => a.RemoveUnfinishedAsync("u1", default))));
    }

    [Fact]
    public async Task An_account_is_closed_before_it_is_removed_and_never_that_of_staff()
    {
        (bool closed, string[] changes, _) = await WithAsync(Whole, "viewer", a => a.CloseAsync("u1", default));
        Assert.True(closed);
        Assert.Equal(["""PUT users/u1 {"enabled":false}""", "POST users/u1/logout"], changes);
        Assert.Equal((false, 0), Short(await WithAsync(Whole, "viewer", a => a.RemoveClosedAsync("u1", default))));
        Assert.Equal(["DELETE users/u1"], (await WithAsync(Whole, "viewer", a => a.RemoveClosedAsync("u1", default), enabled: false)).Changes);
        foreach (string staff in new[] { "admin", "operator" })
        {
            Assert.Equal((false, 0), Short(await WithAsync(Whole, staff, a => a.CloseAsync("u1", default))));
            Assert.Equal((false, 0), Short(await WithAsync(Whole, staff, a => a.RemoveClosedAsync("u1", default), enabled: false)));
        }
    }

    [Fact]
    public async Task A_reset_takes_every_factor_but_the_password_ends_all_sessions_and_sends_a_link()
    {
        (bool done, string[] changes, _) = await WithAsync(Whole, "viewer", a => a.ResetFactorAsync("u1", default));
        Assert.True(done);
        Assert.Equal(
        [
            "DELETE users/u1/credentials/o", "DELETE users/u1/credentials/k", "DELETE users/u1/credentials/r", "POST users/u1/logout",
            """PUT users/u1/execute-actions-email?client_id=fbmcp-gateway&lifespan=86400 ["VERIFY_EMAIL","CONFIGURE_TOTP","CONFIGURE_RECOVERY_AUTHN_CODES"]""",
        ], changes);
        Assert.Equal((false, 0), Short(await WithAsync(Whole, "admin", a => a.ResetFactorAsync("u1", default))));
        Assert.Equal((false, 0), Short(await WithAsync("[]", "viewer", a => a.ResetFactorAsync("u1", default))));
    }

    [Fact]
    public async Task The_log_of_the_sign_ins_is_that_of_the_user()
    {
        IReadOnlyList<AccountEventDto> events = (await WithAsync(Whole, "viewer", a => a.EventsAsync("u1", 0, default))).Result;
        Assert.Equal(
            [new AccountEventDto(new(2027, 1, 1, 10, 0, 0, TimeSpan.Zero), "LOGIN_ERROR", "ann@mail.test", "203.0.113.7", "invalid_user_credentials"), new AccountEventDto(new(2027, 1, 1, 9, 58, 20, TimeSpan.Zero), "LOGOUT", null, null, null)],
            events);
        Assert.Empty((await WithAsync(Whole, "viewer", a => a.EventsAsync("u1", 500, default))).Result);
    }

    private static (bool, int) Short((bool Result, string[] Changes, string[] Given) of) => (of.Result, of.Changes.Length);
}
