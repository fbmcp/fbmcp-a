// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Fbmcp.Auth.Tests;

public class PermissionTests(ApiFactory api, SeparateUsersFactory separate) : IClassFixture<ApiFactory>, IClassFixture<SeparateUsersFactory>
{
    // Written out here on purpose: a change of the role table has to be made twice.
    private static readonly string[] Customer = ["data.read", "own.manage", "records.use", "records.share", "account.manage", "assistant.use"];
    private static readonly string[] Viewer = [.. Customer, "operations.read", "users.search"];
    private static readonly string[] Operator = [.. Viewer, "operations.manage", "support.use"];

    private static readonly string[] AdminOnly =
    [
        "administration.use", "workflows.manage", "agents.manage", "detection.manage", "hygiene.manage", "reports.schedule", "alerting.manage",
        "ai.manage", "licenses.manage", "audit.read", "usage.read", "users.manage", "personal.read",
    ];

    [Fact]
    public void Each_role_has_exactly_its_permissions()
    {
        Assert.Equivalent(Viewer, Permissions.Of(["viewer"], separateUsers: false), strict: true);
        Assert.Equivalent(Customer, Permissions.Of(["viewer"], separateUsers: true), strict: true);
        foreach (bool separateUsers in new[] { false, true })
        {
            Assert.Equal(["records.use", "account.manage"], Permissions.Of(["member"], separateUsers));
            Assert.Equivalent(Operator, Permissions.Of(["operator"], separateUsers), strict: true);
            Assert.Equivalent(Operator.Concat(AdminOnly).ToArray(), Permissions.Of(["viewer", "admin"], separateUsers), strict: true);
            Assert.Empty(Permissions.Of([], separateUsers));
            Assert.Empty(Permissions.Of(["root", "Admin"], separateUsers));
        }
        Assert.Equal(Permissions.All.Count, Permissions.All.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void Only_what_changes_the_installation_or_lets_others_in_needs_a_recent_sign_in() =>
        Assert.Equal(
            ["records.share", "account.manage", "support.use", "workflows.manage", "agents.manage", "detection.manage", "hygiene.manage", "reports.schedule", "alerting.manage", "ai.manage", "licenses.manage", "users.manage"],
            Permissions.All.Where(Permissions.NeedsRecentSignIn));

    [Fact]
    public async Task Me_names_what_the_user_may_do()
    {
        async Task<IReadOnlyList<string>> Of(ApiFactory host, params string[] roles)
        {
            using HttpClient c = host.ClientFor("bob", roles);
            return (await c.GetFromJsonAsync<MeDto>("/v1/me"))!.Permissions;
        }
        Assert.Equivalent(Viewer, await Of(api, "viewer"), strict: true);
        Assert.Equivalent(Customer, await Of(separate, "viewer"), strict: true);
        Assert.Equivalent(Operator, await Of(api, "operator"), strict: true);
        Assert.Contains("workflows.manage", await Of(api, "admin"));
        Assert.Empty(await Of(api));
    }

    [Fact]
    public async Task Someone_without_a_role_only_learns_who_they_are()
    {
        using HttpClient c = api.ClientFor("bob");
        Assert.Equal(HttpStatusCode.OK, (await c.GetAsync("/v1/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await c.GetAsync("/v1/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await c.GetAsync("/openapi/v1.json")).StatusCode);
    }

    [Fact]
    public async Task An_operator_does_not_read_or_change_roles()
    {
        using HttpClient c = api.PortalClient("operator");
        Assert.Equal(HttpStatusCode.Forbidden, (await c.GetAsync("/v1/users/user-dave/roles")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await c.PutAsJsonAsync("/v1/users/user-dave/roles", new { roles = new[] { "admin" } })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await c.GetAsync("/v1/clients/service-accounts")).StatusCode);
    }

    [Fact]
    public async Task The_log_names_the_permission_that_a_refused_user_lacks()
    {
        var log = new Lines();
        await using var logged = api.WithWebHostBuilder(b => b.ConfigureLogging(l => l.AddProvider(log)));
        using HttpClient c = logged.CreateClient();
        c.DefaultRequestHeaders.Authorization = api.PortalClient("operator").DefaultRequestHeaders.Authorization;
        Assert.Equal(HttpStatusCode.Forbidden, (await c.GetAsync("/v1/clients/service-accounts?secret=1")).StatusCode);
        Assert.Contains(log.All, l => l.StartsWith("Refused (needs users.manage): GET /v1/clients/service-accounts user=user-", StringComparison.Ordinal));
        Assert.DoesNotContain(log.All, l => l.StartsWith("Refused", StringComparison.Ordinal) && l.Contains("secret", StringComparison.Ordinal));
    }

    private sealed class Lines : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> All { get; } = [];
        public ILogger CreateLogger(string categoryName) => this;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            All.Enqueue(formatter(state, exception));
        public void Dispose() { }
    }

    private static readonly Dictionary<string, string> OneCall = new() { ["known"] = Permissions.DataRead };

    private static List<string?> PoliciesOf(Action<RouteGroupBuilder> map)
    {
        WebApplicationBuilder b = WebApplication.CreateBuilder();
        b.Services.AddAuthorizationBuilder().AddPermissions(false);
        WebApplication app = b.Build();
        map(app.MapGroup("/x").RequirePermissions(OneCall));
        return [.. ((IEndpointRouteBuilder)app).DataSources.SelectMany(d => d.Endpoints).Select(e => e.Metadata.GetMetadata<IAuthorizeData>()?.Policy)];
    }

    [Fact]
    public void A_call_that_is_not_listed_is_refused()
    {
        Assert.Equal([Permissions.DataRead], PoliciesOf(g => g.MapGet("/a", () => "").WithName("known")));
        Assert.Equal([PermissionAuthorization.Refused], PoliciesOf(g => g.MapGet("/a", () => "").WithName("new")));
        Assert.Equal([PermissionAuthorization.Refused], PoliciesOf(g => g.MapGet("/a", () => "")));
        Assert.Throws<InvalidOperationException>(() => PoliciesOf(g => g.MapGet("/a", () => "").WithName("known").AllowAnonymous()));
    }

    [Fact]
    public async Task The_refusing_policy_refuses_an_admin()
    {
        IAuthorizationService auth = api.Services.GetRequiredService<IAuthorizationService>();
        var admin = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
            [new System.Security.Claims.Claim(AuthClaims.Role, AuthRoles.Admin)], "test", AuthClaims.UserName, AuthClaims.Role));
        Assert.False((await auth.AuthorizeAsync(admin, null, PermissionAuthorization.Refused)).Succeeded);
        Assert.True((await auth.AuthorizeAsync(admin, null, Permissions.AuditRead)).Succeeded);
    }

    [Theory]
    [InlineData("fbmcp-gateway", 1, HttpStatusCode.OK)]
    [InlineData("fbmcp-gateway", 14, HttpStatusCode.OK)]
    [InlineData("fbmcp-gateway", 16, HttpStatusCode.Forbidden)]
    [InlineData("fbmcp-gateway", null, HttpStatusCode.Forbidden)]
    public async Task An_admin_changes_something_only_shortly_after_signing_in(string caller, int? minutesAgo, HttpStatusCode expected)
    {
        using HttpClient c = api.CreateClient();
        c.DefaultRequestHeaders.Add(TestCaller.Header, caller);
        c.DefaultRequestHeaders.Authorization = new("Bearer", TestAuth.Token("alice", ["admin"], "fbmcp-a", signedInAt: minutesAgo is { } m ? DateTimeOffset.UtcNow.AddMinutes(-m) : null));
        using HttpResponseMessage change = await c.PutAsJsonAsync("/v1/users/user-dave/roles", new { roles = new[] { "viewer" } });
        Assert.Equal(expected, change.StatusCode);
        Assert.Equal(expected == HttpStatusCode.Forbidden ? "confirm" : null, change.Headers.TryGetValues("X-Fbmcp-Refused", out IEnumerable<string>? why) ? why.Single() : null);
        Assert.Equal(HttpStatusCode.OK, (await c.GetAsync("/v1/users/user-dave/roles")).StatusCode);
    }

    [Fact]
    public async Task Someone_who_may_not_change_it_is_not_asked_to_sign_in_again()
    {
        using HttpClient c = api.CreateClient();
        c.DefaultRequestHeaders.Authorization = new("Bearer", TestAuth.Token("carol", ["operator"], "fbmcp-a", signedInAt: DateTimeOffset.UtcNow.AddHours(-2)));
        using HttpResponseMessage change = await c.PutAsJsonAsync("/v1/users/user-dave/roles", new { roles = new[] { "admin" } });
        Assert.Equal(HttpStatusCode.Forbidden, change.StatusCode);
        Assert.False(change.Headers.Contains("X-Fbmcp-Refused"));
    }
}
