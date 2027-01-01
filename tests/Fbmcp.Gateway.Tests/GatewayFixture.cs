// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Fbmcp.Auth.Database;
using Fbmcp.Auth.Database.Tests;
using Fbmcp.Auth.Identity;
using Fbmcp.Auth.Tests;
using Fbmcp.Gateway.Data;
using Fbmcp.Gateway.Requests;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fbmcp.Gateway.Tests;

/// <summary>Two copies of the gateway with one database, in front of the stand-ins.</summary>
public sealed class GatewayFixture : IAsyncLifetime
{
    public const string Portal = "https://portal.test";

    private readonly TestDatabase _database = new(
        Environment.GetEnvironmentVariable("FBMCP_GATEWAY_TEST_POSTGRES") ?? "Host=localhost;Port=5432;Username=postgres;Password=postgres", "gateway_test_");

    public StandIns Others { get; } = new();
    public Copy One { get; private set; } = null!;
    public Copy Two { get; private set; } = null!;
    public TestDatabase Database => _database;

    public async Task InitializeAsync()
    {
        await Others.StartAsync();
        await _database.CreateAsync();
        IConfiguration config = new ConfigurationBuilder().AddInMemoryCollection(_database.Settings).Build();
        await DatabaseSetup.RunAsync<GatewayDbContext>(config, DatabaseRules.All, GatewayDbContext.UsePostgres, o => new(o));
        One = new Copy(this);
        Two = new Copy(this);
    }

    public Copy Start(Dictionary<string, string?> settings) => new(this, settings);

    public async Task DisposeAsync()
    {
        await One.DisposeAsync();
        await Two.DisposeAsync();
        await Others.DisposeAsync();
        await _database.DropAsync();
    }

    /// <summary>One copy of the gateway.</summary>
    public sealed class Copy(GatewayFixture fixture, Dictionary<string, string?>? more = null) : WebApplicationFactory<Program>
    {
        private int _port;

        /// <summary>Starts it as in an installation: on a port of its own, where callers show their certificates.</summary>
        public Copy OnTheNetwork()
        {
            _port = StandIns.FreePort();
            UseKestrel();
            StartServer();
            return this;
        }

        /// <summary>Connects as the service that <paramref name="caller"/> names.</summary>
        public HttpClient ClientAs(string caller) =>
            new(fixture.Others.Identity(caller).HandlerTo(ServiceNames.Gateway)) { BaseAddress = new Uri($"https://localhost:{_port}") };

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            foreach ((string name, string? value) in fixture._database.Settings)
            {
                builder.UseSetting(name, value);
            }
            builder.UseSetting("Portal:Url", Portal);
            builder.UseSetting("Auth:ServiceUrl", $"https://localhost:{fixture.Others.AuthPort}");
            builder.UseSetting("Keycloak:Authority", StandIns.Realm);
            builder.UseSetting("Keycloak:MetadataAddress", $"https://localhost:{fixture.Others.KeycloakPort}/realms/fbmcp/.well-known/openid-configuration");
            builder.UseSetting("Keycloak:TokenEndpoint", $"https://localhost:{fixture.Others.KeycloakPort}/token");
            builder.UseSetting("Services:Core", $"https://localhost:{fixture.Others.CorePort}");
            builder.UseSetting("Services:Accounts", $"https://localhost:{fixture.Others.AccountsPort}");
            builder.UseSetting("Services:Assist", $"https://localhost:{fixture.Others.AssistPort}");
            // All tests come from one address.
            builder.UseSetting("Limits:SignInsPerAddress", "1000");
            if (_port != 0)
            {
                builder.UseSetting("Service:Port", $"{_port}");
                builder.UseSetting("Service:LocalPort", $"{StandIns.FreePort()}");
            }
            foreach ((string name, string? value) in more ?? [])
            {
                builder.UseSetting(name, value);
            }
            builder.ConfigureServices(s =>
            {
                if (_port == 0)
                {
                    s.AddTestCaller(ServiceNames.Proxy);
                    s.AddSingleton<IStartupFilter, RawTarget>();
                }
                s.RemoveAll<ServiceIdentity>();
                s.AddSingleton(fixture.Others.Identity(ServiceNames.Gateway));
            });
        }
    }
}

/// <summary>The test server leaves the address as it was sent empty. A real one never does.</summary>
internal sealed class RawTarget : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use((http, following) =>
        {
            Microsoft.AspNetCore.Http.Features.IHttpRequestFeature request = http.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpRequestFeature>()!;
            if (request.RawTarget.Length == 0)
            {
                request.RawTarget = http.Request.Path.ToUriComponent() + http.Request.QueryString;
            }
            return following(http);
        });
        next(app);
    };
}

/// <summary>A browser: it has a key, cookies, and signs what it sends as the portal does.</summary>
public sealed class Browser(GatewayFixture.Copy gateway, HttpClient? connection = null) : IDisposable
{
    private readonly HttpClient _http = connection ?? gateway.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false, BaseAddress = new Uri(GatewayFixture.Portal) });

    public ECDsa Key { get; set; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public Dictionary<string, string> Cookies { get; } = [];
    public TimeSpan ClockIsAhead { get; set; }

    /// <summary>The same browser, as another copy of the gateway sees it.</summary>
    public Browser At(GatewayFixture.Copy other, HttpClient? connection = null)
    {
        var same = new Browser(other, connection) { Key = Key };
        foreach ((string name, string value) in Cookies)
        {
            same.Cookies[name] = value;
        }
        return same;
    }

    public async Task<string> StartAsync(string returnTo = "/homes?x=1")
    {
        using HttpResponseMessage response = await SendAsync(StartRequest(returnTo));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync())).RootElement.GetProperty("address").GetString()!;
    }

    public HttpRequestMessage StartRequest(string returnTo = "/", string? publicKey = null, string origin = GatewayFixture.Portal, bool again = false)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/gateway/session/sign-in")
        {
            Content = new StringContent(JsonSerializer.Serialize(new { publicKey = publicKey ?? Convert.ToBase64String(Key.ExportSubjectPublicKeyInfo()), returnTo, again }), Encoding.UTF8, "application/json"),
        };
        request.Headers.Add("Origin", origin);
        return request;
    }

    public async Task<Browser> SignInAsync(StandIns others, string user)
    {
        using HttpResponseMessage back = await SendAsync(new HttpRequestMessage(HttpMethod.Get, others.SignIn(await StartAsync(), user)));
        Assert.Equal(HttpStatusCode.Redirect, back.StatusCode);
        Assert.Equal("/homes?x=1", back.Headers.Location!.ToString());
        return this;
    }

    public HttpRequestMessage Sign(HttpMethod method, string target, byte[]? body = null)
    {
        var request = new HttpRequestMessage(method, target);
        if (body is not null)
        {
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.ContentType = new("application/json");
        }
        string number = Base64(RandomNumberGenerator.GetBytes(16)), at = (DateTimeOffset.UtcNow + ClockIsAhead).ToUnixTimeMilliseconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
        string hash = Base64(HashOf(body ?? []));
        byte[] signature = Key.SignData(Encoding.UTF8.GetBytes($"fbmcp-request-1\n{method}\n{target}\n{hash}\n{at}\n{number}"), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        request.Headers.Add(SignedRequest.SignatureHeader, Base64(signature));
        request.Headers.Add(SignedRequest.BodyHeader, hash);
        request.Headers.Add(SignedRequest.TimeHeader, at);
        request.Headers.Add(SignedRequest.NumberHeader, number);
        return request;
    }

    public async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, HttpCompletionOption wait = HttpCompletionOption.ResponseContentRead, CancellationToken ct = default)
    {
        if (Cookies.Count > 0)
        {
            request.Headers.Add("Cookie", string.Join("; ", Cookies.Select(c => $"{c.Key}={c.Value}")));
        }
        HttpResponseMessage response = await _http.SendAsync(request, wait, ct);
        foreach (string set in response.Headers.TryGetValues("Set-Cookie", out IEnumerable<string>? all) ? all : [])
        {
            string[] pair = set.Split(';')[0].Split('=', 2);
            if (pair[1].Length == 0)
            {
                Cookies.Remove(pair[0]);
            }
            else
            {
                Cookies[pair[0]] = pair[1];
            }
        }
        return response;
    }

    public Task<HttpResponseMessage> GetAsync(string target) => SendAsync(Sign(HttpMethod.Get, target));

    public static byte[] HashOf(byte[] body)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        for (int at = 0; at < body.Length; at += 1024 * 1024)
        {
            hash.AppendData(SHA256.HashData(body.AsSpan(at, Math.Min(1024 * 1024, body.Length - at))));
        }
        return hash.GetHashAndReset();
    }

    private static string Base64(byte[] bytes) => System.Buffers.Text.Base64Url.EncodeToString(bytes);

    public void Dispose() => _http.Dispose();
}
