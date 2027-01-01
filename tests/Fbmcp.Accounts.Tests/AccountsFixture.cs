// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Runtime.CompilerServices;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Fbmcp.Accounts.Data;
using Fbmcp.Accounts.Departures;
using Fbmcp.Accounts.Mail;
using Fbmcp.Auth;
using Fbmcp.Auth.Database;
using Fbmcp.Auth.Database.Tests;
using Fbmcp.Auth.Identity;
using Fbmcp.Auth.Tests;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Fbmcp.Accounts.Tests;

public sealed class TestTime : TimeProvider
{
    public DateTimeOffset Now { get; set; } = new(2027, 1, 4, 9, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => Now;
}

/// <summary>fbmcp-a and Keycloak behind it.</summary>
internal sealed class FakeAccounts : IAccounts
{
    public ConcurrentDictionary<string, Account> Users { get; } = new();
    public ConcurrentQueue<string> Links { get; } = new();
    public bool IsDown { get; set; }

    public Task<Account?> FindAsync(string email, CancellationToken ct) => Answer(Users.Values.SingleOrDefault(u => u.Email == email));

    public Task<Account?> ReadAsync(string userId, CancellationToken ct) => Answer(Users.GetValueOrDefault(userId));

    public Task<string> CreateAsync(string email, string factor, bool invited, CancellationToken ct)
    {
        var account = new Account(Guid.NewGuid().ToString(), email, false, false);
        Assert.DoesNotContain(Users.Values, u => u.Email == email);
        Users[account.UserId] = account;
        Links.Enqueue(email + " " + factor + (invited ? " invited" : ""));
        return Answer(account.UserId);
    }

    public Task<bool> RemoveUnfinishedAsync(string userId, CancellationToken ct) => Answer(!Users[userId].HasPassword && Users.TryRemove(userId, out _));

    public Task<bool> ResetFactorAsync(string userId, CancellationToken ct)
    {
        if (!IsDown && Users.TryGetValue(userId, out Account? a))
        {
            Users[userId] = a with { HasFactor = false };
            Links.Enqueue(a.Email + " reset");
        }
        return Answer(Users.ContainsKey(userId));
    }

    public async IAsyncEnumerable<AccountEvent> EventsAsync(string userId, [EnumeratorCancellation] CancellationToken ct)
    {
        yield return new AccountEvent(new(2027, 1, 4, 8, 0, 0, TimeSpan.Zero), "LOGIN", (await ReadAsync(userId, ct))?.Email, "203.0.113.7", null);
    }

    public Task<bool> CloseAsync(string userId, CancellationToken ct)
    {
        if (!IsDown && Users.TryGetValue(userId, out Account? a) && !a.IsStaff)
        {
            Closed[userId] = true;
        }
        return Answer(!Users.TryGetValue(userId, out Account? b) || !b.IsStaff);
    }

    public Task<bool> RemoveClosedAsync(string userId, CancellationToken ct) => Answer(!Users.ContainsKey(userId) || (Closed.ContainsKey(userId) && Users.TryRemove(userId, out _)));

    public ConcurrentDictionary<string, bool> Closed { get; } = new();

    /// <summary>Somebody who finished signing up, or whom an admin made.</summary>
    public Account Add(string email, bool isAdmin = false) => Users.AddOrUpdate(
        Users.Values.SingleOrDefault(u => u.Email == email)?.UserId ?? Guid.NewGuid().ToString(), id => new(id, email, true, true, isAdmin, isAdmin), (_, u) => u with { HasPassword = true, HasFactor = true });

    private Task<T> Answer<T>(T value) => IsDown ? Task.FromException<T>(new AuthServiceException("down")) : Task.FromResult(value);
}

/// <summary>The list at the key service.</summary>
internal sealed class FakeLeft(TimeProvider time) : ILeftLately
{
    public ConcurrentDictionary<string, DateOnly> Left { get; } = new();
    public ConcurrentQueue<string> Destroyed { get; } = new();
    public bool IsDown { get; set; }

    public Task AddAsync(string userId, CancellationToken ct)
    {
        Check();
        Left[userId] = DateOnly.FromDateTime(time.GetUtcNow().UtcDateTime);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<Left>> ListAsync(CancellationToken ct)
    {
        Check();
        return Task.FromResult<IReadOnlyList<Left>>([.. Left.Select(l => new Left(l.Key, l.Value))]);
    }

    public Task DestroyKeysAsync(string userId, CancellationToken ct)
    {
        Check();
        Destroyed.Enqueue(userId);
        return Task.CompletedTask;
    }

    private void Check()
    {
        if (IsDown)
        {
            throw new Fbmcp.Auth.Keys.KeysUnavailableException("down");
        }
    }
}

/// <summary>The mail provider.</summary>
internal sealed class FakeBrevo : HttpMessageHandler
{
    public ConcurrentQueue<JsonElement> Got { get; } = new();
    public ConcurrentQueue<string> Forgot { get; } = new();
    public HttpStatusCode Answer { get; set; } = HttpStatusCode.Created;

    public List<JsonElement> To(string email) => [.. Got.Where(m => m.GetProperty("to")[0].GetProperty("email").GetString() == email)];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Assert.Equal("test-only", request.Headers.GetValues("api-key").Single());
        if (request.Method == HttpMethod.Delete)
        {
            Forgot.Enqueue(Uri.UnescapeDataString(request.RequestUri!.AbsolutePath));
            return new HttpResponseMessage(Answer == HttpStatusCode.Created ? HttpStatusCode.NoContent : Answer);
        }
        if (Answer == HttpStatusCode.Created)
        {
            Got.Enqueue(JsonDocument.Parse(await request.Content!.ReadAsStringAsync(cancellationToken)).RootElement);
        }
        return new HttpResponseMessage(Answer);
    }
}

/// <summary>Tokens are <c>test:{user}:{role}</c>, of somebody who has just signed in.</summary>
internal sealed class FakeAuth() : AuthApiClient(
    new HttpClient { BaseAddress = new Uri("http://fbmcp-a.test") }, new MemoryCache(new MemoryCacheOptions()),
    Options.Create(new AuthOptions { ServiceUrl = new Uri("http://fbmcp-a.test"), Audience = "fbmcp-a" }))
{
    public override Task<AuthUser?> IntrospectAsync(string token, CancellationToken ct) =>
        Task.FromResult(token.Split(':') is ["test", var user, var role] ? new AuthUser("user-" + user, user, [role]) { SignedInAt = DateTimeOffset.UtcNow.AddYears(10) } : null);
}

/// <summary>The service with its own database. Its work is done when a test says so, and not in the background.</summary>
public class AccountsFixture : WebApplicationFactory<Program>, IAsyncLifetime
{
    private readonly TestDatabase _database = new(
        Environment.GetEnvironmentVariable("FBMCP_GATEWAY_TEST_POSTGRES") ?? "Host=localhost;Port=5432;Username=postgres;Password=postgres", "accounts_test_");

    protected virtual bool SignUp => true;
    internal FakeAccounts Keycloak { get; } = new();
    internal FakeBrevo Brevo { get; } = new();
    internal FakeLeft Left => _left ??= new FakeLeft(Time);
    private FakeLeft? _left;

    /// <summary>Which service asks whom it has to forget.</summary>
    public string LeaverService { get; set; } = ServiceNames.Houses;
    public TestTime Time { get; } = new();
    public TestDatabase Database => _database;

    public async Task InitializeAsync()
    {
        await _database.CreateAsync();
        await DatabaseSetup.RunAsync<AccountsDbContext>(new ConfigurationBuilder().AddInMemoryCollection(_database.Settings).Build(), DatabaseRules.All, AccountsDbContext.UsePostgres, o => new(o));
        _ = Server;
    }

    async Task IAsyncLifetime.DisposeAsync()
    {
        await DisposeAsync();
        await _database.DropAsync();
        Brevo.Dispose();
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        foreach ((string name, string? value) in _database.Settings.Where(s => s.Key != "ConnectionStrings:Migrations"))
        {
            builder.UseSetting(name, value);
        }
        builder.UseSetting("Auth:ServiceUrl", "https://fbmcp-a.test");
        builder.UseSetting("Accounts:Key", string.Concat(Enumerable.Repeat("a1", 32)));
        builder.UseSetting("Accounts:PortalUrl", "https://portal.test");
        builder.UseSetting("Accounts:SignUp", SignUp ? "true" : "false");
        builder.UseSetting("Accounts:TermsUrl", "https://portal.test/terms");
        builder.UseSetting("Accounts:PrivacyUrl", "https://portal.test/privacy");
        builder.UseSetting("Accounts:TermsVersion", "1");
        builder.UseSetting("Accounts:AgreementUrl", "https://portal.test/agreement");
        builder.UseSetting("Accounts:SuppliersUrl", "https://portal.test/suppliers");
        builder.UseSetting("Accounts:GuestNoticeUrl", "https://portal.test/guests");
        builder.UseSetting("Mail:ApiKey", "test-only");
        builder.UseSetting("Mail:From", "Portal <hello@portal.test>");
        builder.ConfigureServices(s =>
        {
            s.AddTestCaller(p => p.StartsWithSegments("/internal/v1/leavers") ? LeaverService : p.StartsWithSegments("/internal") ? ServiceNames.Keycloak : ServiceNames.Gateway);
            foreach (ServiceDescriptor loop in s.Where(d => d.ServiceType == typeof(IHostedService) && d.ImplementationType is { IsGenericType: true } t && t.GetGenericTypeDefinition() == typeof(WorkLoop<>)).ToList())
            {
                s.Remove(loop);
            }
            s.RemoveAll<TimeProvider>();
            s.AddSingleton<TimeProvider>(Time);
            s.RemoveAll<IAccounts>();
            s.AddSingleton<IAccounts>(Keycloak);
            s.RemoveAll<ILeftLately>();
            s.AddSingleton<ILeftLately>(Left);
            s.RemoveAll<AuthApiClient>();
            s.AddSingleton<AuthApiClient, FakeAuth>();
            s.AddHttpClient<Brevo>().ConfigurePrimaryHttpMessageHandler(() => Brevo);
        });
    }

    public HttpClient As(string user, string role)
    {
        HttpClient c = CreateClient();
        c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", $"test:{user}:{role}");
        return c;
    }

    /// <summary>Does everything that waits.</summary>
    internal async Task WorkAsync<TWork>() where TWork : class, IWork
    {
        while (await Services.GetRequiredService<TWork>().NextAsync(default))
        {
        }
    }
}

public sealed class ClosedFixture : AccountsFixture
{
    protected override bool SignUp => false;
}
