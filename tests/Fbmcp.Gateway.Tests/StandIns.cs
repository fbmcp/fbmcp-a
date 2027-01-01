// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Fbmcp.Auth;
using Fbmcp.Auth.Identity;
using Fbmcp.Auth.Tests;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Fbmcp.Gateway.Tests;

/// <summary>
/// Keycloak, fbmcp-a and fbmcp-c as the gateway sees them, over real connections with certificates. Signing in, sessions and
/// refresh tokens behave as in the real ones.
/// </summary>
public sealed class StandIns : IAsyncDisposable
{
    public const string Realm = "https://sign-in.test/realms/fbmcp";

    private readonly RSA _key = RSA.Create(2048);
    private readonly List<WebApplication> _services = [];
    private readonly ConcurrentDictionary<string, (string User, string Challenge, string Nonce)> _codes = new();
    private readonly ConcurrentDictionary<string, string> _refresh = new();
    private readonly ConcurrentDictionary<string, (string User, string Session)> _tokens = new();
    private readonly ConcurrentDictionary<string, string> _sessions = new();

    public X509Certificate2 Authority { get; } = TestCaller.Authority();
    public HashSet<string> Disabled { get; } = [];
    public int TokenSeconds { get; set; } = 300;
    private int _refreshes, _streams;
    public int Refreshes => _refreshes;
    public bool AuthIsDown { get; set; }
    public ConcurrentQueue<(string Path, string Headers, string Body, bool Complete)> Seen { get; } = new();
    public int KeycloakPort { get; private set; }
    public int AuthPort { get; private set; }
    public int CorePort { get; private set; }
    public int AccountsPort { get; private set; }
    public int AssistPort { get; private set; }
    public int StreamsOpen => _streams;

    public ServiceIdentity Identity(string name) => new(TestCaller.Certificate(name, Authority), X509CertificateLoader.LoadCertificate(Authority.RawData));

    public async Task StartAsync()
    {
        KeycloakPort = await StartAsync(ServiceNames.Keycloak, new ServiceCallers().Allow("/", ServiceNames.Gateway), MapKeycloak);
        AuthPort = await StartAsync(ServiceNames.Auth, new ServiceCallers().Allow("/", ServiceNames.Gateway), MapAuth);
        AccountsPort = await StartAsync(ServiceNames.Accounts, new ServiceCallers().Allow("/", ServiceNames.Gateway), MapAccounts);
        CorePort = await StartAsync(ServiceNames.Core, new ServiceCallers().Allow("/", ServiceNames.Gateway), MapCore);
        AssistPort = await StartAsync(ServiceNames.Assist, new ServiceCallers().Allow("/", ServiceNames.Gateway), app => app.MapPost("/v1/chat", EndlessAsync));
    }

    /// <summary>The user signs in on Keycloak's page. Returns where the browser is sent.</summary>
    public string SignIn(string address, string user)
    {
        Dictionary<string, Microsoft.Extensions.Primitives.StringValues> q = QueryHelpers.ParseQuery(new Uri(address).Query);
        string code = Guid.NewGuid().ToString("N");
        _codes[code] = (user, q["code_challenge"].ToString(), q["nonce"].ToString());
        return QueryHelpers.AddQueryString(q["redirect_uri"].ToString(), new Dictionary<string, string?> { ["state"] = q["state"], ["iss"] = Realm, ["code"] = code });
    }

    public void EndAtKeycloak(string user)
    {
        foreach (string session in _sessions.Where(s => s.Value == user).Select(s => s.Key))
        {
            _sessions.TryRemove(session, out _);
        }
    }

    public IReadOnlyCollection<string> SessionsOf(string user) => [.. _sessions.Where(s => s.Value == user).Select(s => s.Key)];

    /// <summary>Every token that was ever given.</summary>
    public IEnumerable<string> Tokens => _tokens.Keys.Concat(_refresh.Keys);

    private bool Counts(string? token, out (string User, string Session) of)
    {
        of = default;
        return token is not null && _tokens.TryGetValue(token, out of) && _sessions.ContainsKey(of.Session) && !Disabled.Contains(of.User);
    }

    private void MapKeycloak(WebApplication app)
    {
        app.MapGet("/realms/fbmcp/.well-known/openid-configuration", () => Results.Json(new { issuer = Realm, jwks_uri = $"https://localhost:{KeycloakPort}/keys" }));
        app.MapGet("/keys", () =>
        {
            RSAParameters p = _key.ExportParameters(false);
            return Results.Json(new { keys = new[] { new { kty = "RSA", use = "sig", kid = "k", alg = "RS256", n = Base64UrlEncoder.Encode(p.Modulus), e = Base64UrlEncoder.Encode(p.Exponent) } } });
        });
        app.MapPost("/token", async (HttpContext http) =>
        {
            IFormCollection form = await http.Request.ReadFormAsync();
            if (form["grant_type"] == "refresh_token")
            {
                // Each one counts once, and using it again ends the session.
                if (!_refresh.TryRemove(form["refresh_token"].ToString(), out string? of) || !_sessions.TryGetValue(of, out string? user) || Disabled.Contains(user))
                {
                    return Results.Json(new { error = "invalid_grant" }, statusCode: 400);
                }
                Interlocked.Increment(ref _refreshes);
                await Task.Delay(100);
                return Grant(user, of, null);
            }
            if (!_codes.TryRemove(form["code"].ToString(), out (string User, string Challenge, string Nonce) code)
                || Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"].ToString()))) != code.Challenge)
            {
                return Results.Json(new { error = "invalid_grant" }, statusCode: 400);
            }
            string session = Guid.NewGuid().ToString();
            _sessions[session] = code.User;
            return Grant(code.User, session, code.Nonce);
        });
    }

    private IResult Grant(string user, string session, string? nonce)
    {
        string access = "access-" + Guid.NewGuid().ToString("N"), refresh = "refresh-" + Guid.NewGuid().ToString("N");
        _tokens[access] = (user, session);
        _refresh[refresh] = session;
        string? id = nonce is null ? null : new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Realm,
            Audience = "fbmcp-gateway",
            Claims = new Dictionary<string, object> { ["sub"] = user, ["sid"] = session, ["nonce"] = nonce },
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(_key) { KeyId = "k" }, SecurityAlgorithms.RsaSha256),
        });
        return Results.Json(new { access_token = access, refresh_token = refresh, id_token = id, expires_in = TokenSeconds, refresh_expires_in = 1800 });
    }

    private void MapAuth(WebApplication app)
    {
        app.Use((http, next) =>
        {
            http.Response.StatusCode = 503;
            return AuthIsDown ? Task.CompletedTask : Continue();
            Task Continue()
            {
                http.Response.StatusCode = 200;
                return next(http);
            }
        });
        app.MapPost("/internal/v1/introspect", (JsonElement body) =>
            Counts(body.GetProperty("token").GetString(), out (string User, string Session) of) && body.GetProperty("audience").GetString() == "fbmcp-a"
                ? Results.Json(new { active = true, userId = of.User, userName = of.User, roles = Array.Empty<string>() })
                : Results.Json(new { active = false }));
        app.MapPost("/internal/v1/exchange", (JsonElement body) =>
        {
            if (!Counts(body.GetProperty("subjectToken").GetString(), out (string User, string Session) of))
            {
                return Results.StatusCode(502);
            }
            string token = body.GetProperty("audience").GetString() + "-" + Guid.NewGuid().ToString("N");
            _tokens[token] = of;
            return Results.Json(new { accessToken = token, expiresIn = TokenSeconds });
        });
        app.MapPost("/internal/v1/sessions/end", (JsonElement body) =>
        {
            string session = body.GetProperty("sessionId").GetString()!;
            return Results.Json(new
            {
                found = _sessions.TryGetValue(session, out string? user) && user == body.GetProperty("userId").GetString() && _sessions.TryRemove(session, out _),
            });
        });
        app.MapGet("/v1/me", (HttpContext http) => Counts(Bearer(http), out (string User, string Session) of) ? Results.Text(Bearer(http)![..6] + " " + of.User) : Results.Unauthorized());
    }

    /// <summary>Says what it got, and answers as fbmcp-accounts would to a form with a mistake, or with "good" in it.</summary>
    private void MapAccounts(WebApplication app)
    {
        app.MapPost("/v1/account/data", (HttpContext http, JsonElement body) => !Counts(Bearer(http), out (string User, string Session) of) ? Results.Unauthorized()
            : body.GetProperty("secret").GetString() == "good" ? Results.Text(JsonSerializer.Serialize(new { part = "Account", row = new { email = of.User + "@mail.test" } }), "application/x-ndjson")
            : Results.StatusCode(410));
        app.MapFallback((Delegate)AnswerAsync);
    }

    private async Task<IResult> AnswerAsync(HttpContext http)
    {
        using var body = new StreamReader(http.Request.Body);
        string form = await body.ReadToEndAsync();
        Seen.Enqueue((http.Request.Path + http.Request.QueryString, string.Join("\n", http.Request.Headers.Select(h => $"{h.Key}: {h.Value}")), form, true));
        http.Response.Headers.Append("Set-Cookie", "x=y");
        return form.Contains("good", StringComparison.Ordinal) ? Results.NoContent() : Results.Problem("no", statusCode: HttpMethods.IsGet(http.Request.Method) ? 200 : 400);
    }

    /// <summary>An answer that goes on until the other side leaves.</summary>
    private async Task EndlessAsync(HttpContext http)
    {
        Interlocked.Increment(ref _streams);
        try
        {
            http.Response.ContentType = "text/event-stream";
            while (true)
            {
                await http.Response.WriteAsync("data: x\n\n", http.RequestAborted);
                await http.Response.Body.FlushAsync(http.RequestAborted);
                await Task.Delay(200, http.RequestAborted);
            }
        }
        finally
        {
            Interlocked.Decrement(ref _streams);
        }
    }

    private void MapCore(WebApplication app)
    {
        app.Use((http, next) =>
        {
            string? token = Bearer(http);
            if (token?.StartsWith("fbmcp-c-", StringComparison.Ordinal) != true || !Counts(token, out _))
            {
                http.Response.StatusCode = 401;
                return Task.CompletedTask;
            }
            return next(http);
        });
        app.MapGet("/api/v1/stream/work", EndlessAsync);
        app.MapGet("/api/v1/slow", EndlessAsync);
        app.MapPost("/api/v1/own-data", async (HttpContext http) =>
        {
            if (Counts(Bearer(http), out (string User, string Session) of) && of.User == "stale")
            {
                http.Response.Headers["X-Fbmcp-Refused"] = "confirm";
                http.Response.StatusCode = 403;
                return;
            }
            http.Response.ContentType = "application/x-ndjson";
            string[] rows =
            [
                """{"part":"Boards","row":{"id":1,"boardName":"=cmd()","parts":[1,2]}}""",
                """{"part":"Boards","row":{"id":2,"boardName":"Μαρία, \"x\"\nz","parts":null}}""",
                """{"part":"Reports/..","row":{"of":"__"}}""".Replace("__", of.User, StringComparison.Ordinal),
            ];
            await http.Response.WriteAsync(string.Join("\n", rows) + "\n");
            if (of.User == "broken")
            {
                await http.Response.Body.FlushAsync();
                http.Abort();
            }
        });
        app.MapDelete("/api/v1/workflows/w", (HttpContext http) =>
        {
            http.Response.Headers["X-Fbmcp-Refused"] = "confirm";
            return Results.StatusCode(403);
        });
        app.MapDelete("/api/v1/workflows/other", (HttpContext http) =>
        {
            http.Response.Headers["X-Fbmcp-Refused"] = "signed-out";
            return Results.StatusCode(403);
        });
        app.MapFallback(async (HttpContext http) =>
        {
            string headers = string.Join("\n", http.Request.Headers.Select(h => $"{h.Key}: {h.Value}"));
            using var body = new MemoryStream();
            bool complete = false;
            try
            {
                await http.Request.Body.CopyToAsync(body);
                complete = true;
            }
            finally
            {
                Seen.Enqueue((http.Request.Path + http.Request.QueryString, headers, Convert.ToHexString(SHA256.HashData(body.ToArray())), complete));
            }
            Counts(Bearer(http), out (string User, string Session) of);
            http.Response.Headers.Append("Set-Cookie", "x=y");
            http.Response.Headers.ContentType = "text/html";
            http.Response.Headers.ETag = "\"1\"";
            await http.Response.WriteAsync(of.User);
        });
    }

    private static string? Bearer(HttpContext http) => http.Request.Headers.Authorization.ToString() is { Length: > 7 } h ? h[7..] : null;

    private async Task<int> StartAsync(string name, ServiceCallers callers, Action<WebApplication> map)
    {
        int port = FreePort();
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.SetMinimumLevel(LogLevel.Error);
        builder.Configuration["Service:Port"] = $"{port}";
        builder.Configuration["Service:LocalPort"] = $"{FreePort()}";
        builder.Services.AddSingleton(Identity(name)).AddSingleton(TimeProvider.System);
        builder.AddServiceIdentity();
        builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = null);
        WebApplication app = builder.Build();
        app.UseServiceCallers(callers);
        map(app);
        await app.StartAsync();
        _services.Add(app);
        return port;
    }

    public static int FreePort()
    {
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (WebApplication app in _services)
        {
            await app.DisposeAsync();
        }
        _key.Dispose();
    }
}
