// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Fbmcp.Auth.Database;
using Fbmcp.Auth.Database.Tests;
using Fbmcp.Auth.Identity;
using Fbmcp.Auth.Tests;
using Fbmcp.Gateway.Requests;
using Npgsql;
using Microsoft.Extensions.DependencyInjection;

namespace Fbmcp.Gateway.Tests;

/// <summary>What the gateway lets through, and the attacks it stops.</summary>
public sealed class GatewayTests(GatewayFixture g) : IClassFixture<GatewayFixture>
{
    private const string Session = "__Host-fbmcp-session", Attempt = "__Host-fbmcp-sign-in";

    private Task<Browser> SignedInAsync(string user) => new Browser(g.One).SignInAsync(g.Others, user);

    private static string? Rule(HttpResponseMessage r) => r.Headers.TryGetValues("X-Fbmcp-Refused", out IEnumerable<string>? v) ? v.Single() : null;

    private static async Task RefusedAsync(string rule, Task<HttpResponseMessage> request)
    {
        using HttpResponseMessage r = await request;
        Assert.Equal(rule, Rule(r));
        Assert.False(r.IsSuccessStatusCode);
    }

    [Fact]
    public async Task A_user_signs_in_and_reaches_a_service_with_a_token_for_that_service_alone()
    {
        using var browser = new Browser(g.One);
        string address = await browser.StartAsync();
        Assert.StartsWith(StandIns.Realm + "/protocol/openid-connect/auth?", address, StringComparison.Ordinal);
        using HttpResponseMessage back = await browser.SendAsync(new HttpRequestMessage(HttpMethod.Get, g.Others.SignIn(address, "ada")));
        string cookie = back.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith(Session, StringComparison.Ordinal));
        Assert.All(["path=/", "secure", "httponly", "samesite=strict"], part => Assert.Contains(part, cookie, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain("expires", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Attempt, browser.Cookies.Keys);

        HttpRequestMessage request = browser.Sign(HttpMethod.Get, "/gateway/core/api/v1/things?a=b%20c&d=%2F");
        request.Headers.Add("Authorization", "Bearer mine");
        request.Headers.Add("X-Forwarded-For", "9.9.9.9, 1.2.3.4");
        request.Headers.Add("X-Fbmcp-Whatever", "x");
        request.Headers.Add("If-Match", "\"7\"");
        using HttpResponseMessage r = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal("ada", await r.Content.ReadAsStringAsync());
        Assert.Equal("\"1\"", r.Headers.ETag!.Tag);
        Assert.False(r.Headers.Contains("Set-Cookie"));
        Assert.Contains("sandbox", r.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.Matches("^[0-9a-f]{32}$", r.Headers.GetValues("X-Request-Id").Single());

        (string path, string headers, _, _) = g.Others.Seen.Last(s => s.Path.StartsWith("/api/v1/things", StringComparison.Ordinal));
        Assert.Equal("/api/v1/things?a=b%20c&d=%2F", path);
        Assert.Contains("Authorization: Bearer fbmcp-c-", headers, StringComparison.Ordinal);
        // The proxy's own word about the address, not what the browser claims.
        Assert.Contains("X-Forwarded-For: 1.2.3.4", headers, StringComparison.Ordinal);
        Assert.Contains("If-Match: \"7\"", headers, StringComparison.Ordinal);
        Assert.All(["Cookie", "X-Fbmcp", "9.9.9.9", "mine"], hidden => Assert.DoesNotContain(hidden, headers, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(r.Headers.GetValues("X-Request-Id").Single(), headers, StringComparison.Ordinal);

        Assert.Equal("access ada", await (await browser.GetAsync("/gateway/auth/v1/me")).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A_copied_cookie_opens_nothing()
    {
        using Browser victim = await SignedInAsync("copied");
        using var thief = new Browser(g.One);
        thief.Cookies[Session] = victim.Cookies[Session];

        foreach ((HttpMethod method, string target) in new[]
        {
            (HttpMethod.Get, "/gateway/core/api/v1/things"), (HttpMethod.Post, "/gateway/core/api/v1/things"), (HttpMethod.Get, "/gateway/core/api/v1/stream/work"),
            (HttpMethod.Get, "/gateway/session"), (HttpMethod.Get, "/gateway/session/all"), (HttpMethod.Post, "/gateway/session/sign-out"), (HttpMethod.Post, "/gateway/session/refresh"),
        })
        {
            await RefusedAsync(Rules.Signature, thief.SendAsync(new HttpRequestMessage(method, target)));
            await RefusedAsync(Rules.Signature, thief.SendAsync(thief.Sign(method, target)));
        }

        // A key comes only with a new sign-in, and that one does not touch the session of the cookie.
        string address = await thief.StartAsync();
        Assert.NotEmpty(address);
        await RefusedAsync(Rules.Signature, thief.GetAsync("/gateway/session"));
        Assert.Equal(HttpStatusCode.OK, (await victim.GetAsync("/gateway/session")).StatusCode);
    }

    [Fact]
    public async Task A_signed_request_counts_once_at_every_copy_of_the_gateway()
    {
        using Browser one = await SignedInAsync("repeat");
        using Browser two = one.At(g.Two);
        HttpRequestMessage first = one.Sign(HttpMethod.Post, "/gateway/core/api/v1/pay", "{}"u8.ToArray());
        HttpRequestMessage Copy()
        {
            var copy = new HttpRequestMessage(first.Method, first.RequestUri!.PathAndQuery is { } p ? p : "") { Content = new ByteArrayContent("{}"u8.ToArray()) };
            foreach (KeyValuePair<string, IEnumerable<string>> h in first.Headers.Where(h => h.Key.StartsWith("X-Fbmcp", StringComparison.Ordinal)))
            {
                copy.Headers.Add(h.Key, h.Value);
            }
            return copy;
        }
        Assert.Equal(HttpStatusCode.OK, (await one.SendAsync(first)).StatusCode);
        await RefusedAsync(Rules.Repeated, one.SendAsync(Copy()));
        await RefusedAsync(Rules.Repeated, two.SendAsync(Copy()));
        Assert.Equal(HttpStatusCode.OK, (await two.GetAsync("/gateway/core/api/v1/things")).StatusCode);
    }

    [Fact]
    public async Task A_changed_request_is_refused()
    {
        using Browser browser = await SignedInAsync("changed");
        HttpRequestMessage other = browser.Sign(HttpMethod.Get, "/gateway/core/api/v1/things?house=1");
        other.RequestUri = new Uri("/gateway/core/api/v1/things?house=2", UriKind.Relative);
        await RefusedAsync(Rules.Signature, browser.SendAsync(other));

        other = browser.Sign(HttpMethod.Get, "/gateway/core/api/v1/things");
        other.Method = HttpMethod.Delete;
        await RefusedAsync(Rules.Signature, browser.SendAsync(other));

        other = browser.Sign(HttpMethod.Post, "/gateway/core/api/v1/body-changed", "{\"price\":1}"u8.ToArray());
        other.Content = new ByteArrayContent("{\"price\":2}"u8.ToArray());
        await RefusedAsync(Rules.Signature, browser.SendAsync(other));
        Assert.DoesNotContain(g.Others.Seen, s => s.Path == "/api/v1/body-changed");

        other = browser.Sign(HttpMethod.Get, "/gateway/core/api/v1/things");
        other.Headers.Remove(SignedRequest.TimeHeader);
        other.Headers.Add(SignedRequest.TimeHeader, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString(System.Globalization.CultureInfo.InvariantCulture) + "0");
        await RefusedAsync(Rules.Signature, browser.SendAsync(other));
    }

    [Fact]
    public async Task A_large_file_arrives_whole_only_when_it_was_signed()
    {
        using Browser browser = await SignedInAsync("upload");
        byte[] file = RandomNumberGenerator.GetBytes((5 * 1024 * 1024) + 17);
        const string Target = "/gateway/core/api/v1/workflows/w/ingest";
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(browser.Sign(HttpMethod.Post, Target, file))).StatusCode);
        Assert.Contains(g.Others.Seen, s => s.Complete && s.Body == Convert.ToHexString(SHA256.HashData(file)));

        foreach (int size in new[] { 0, 1024 * 1024, 2 * 1024 * 1024 })
        {
            byte[] exact = RandomNumberGenerator.GetBytes(size);
            Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(browser.Sign(HttpMethod.Post, Target, exact))).StatusCode);
            Assert.Contains(g.Others.Seen, s => s.Complete && s.Body == Convert.ToHexString(SHA256.HashData(exact)));
        }

        // The last byte is another one, long after the first pieces were passed on.
        HttpRequestMessage changed = browser.Sign(HttpMethod.Post, Target, file);
        byte[] other = [.. file];
        other[^1] ^= 1;
        changed.Content = new ByteArrayContent(other);
        await RefusedAsync(Rules.Signature, browser.SendAsync(changed));
        Assert.DoesNotContain(g.Others.Seen, s => s.Complete && s.Body == Convert.ToHexString(SHA256.HashData(other)));
    }

    /// <summary>As in an installation: with certificates, and with what the web server itself refuses.</summary>
    [Fact]
    public async Task Over_real_connections_only_the_proxy_gets_in_and_large_bodies_do_not()
    {
        await using GatewayFixture.Copy copy = g.Start([]).OnTheNetwork();
        using Browser browser = (await SignedInAsync("network")).At(copy, copy.ClientAs(ServiceNames.Proxy));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/gateway/core/api/v1/things?q=%2F%20%C3%A9&r=a+b")).StatusCode);
        Assert.Contains(g.Others.Seen, s => s.Path == "/api/v1/things?q=%2F%20%C3%A9&r=a+b");
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await browser.SendAsync(browser.Sign(HttpMethod.Post, "/gateway/auth/v1/users", new byte[(1024 * 1024) + 1]))).StatusCode);

        foreach (string caller in new[] { ServiceNames.Core, ServiceNames.Gateway, "daph" })
        {
            using Browser other = browser.At(copy, copy.ClientAs(caller));
            using HttpResponseMessage r = await other.GetAsync("/gateway/session");
            Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
        }
    }

    [Fact]
    public async Task A_wrong_clock_is_told_the_time()
    {
        using Browser browser = await SignedInAsync("clock");
        browser.ClockIsAhead = TimeSpan.FromMinutes(-5);
        using HttpResponseMessage r = await browser.GetAsync("/gateway/session");
        Assert.Equal(Rules.Clock, Rule(r));
        long time = long.Parse(r.Headers.GetValues("X-Fbmcp-Time").Single(), System.Globalization.CultureInfo.InvariantCulture);
        Assert.InRange(time, DateTimeOffset.UtcNow.AddSeconds(-10).ToUnixTimeMilliseconds(), DateTimeOffset.UtcNow.AddSeconds(10).ToUnixTimeMilliseconds());
    }

    [Fact]
    public async Task The_next_request_of_a_removed_user_is_refused_everywhere()
    {
        foreach (string target in new[] { "/gateway/core/api/v1/things", "/gateway/auth/v1/me", "/gateway/session", "/gateway/session/all" })
        {
            string user = "removed" + target.GetHashCode(StringComparison.Ordinal);
            using Browser browser = await SignedInAsync(user);
            Assert.True((await browser.GetAsync(target)).IsSuccessStatusCode);
            g.Others.Disabled.Add(user);
            await RefusedAsync(Rules.SignedOut, browser.GetAsync(target));
            g.Others.Disabled.Remove(user);
            // The session is gone, not only refused.
            await RefusedAsync(Rules.SignedOut, browser.GetAsync(target));
        }
    }

    [Fact]
    public async Task An_open_answer_ends_when_the_user_is_removed()
    {
        using Browser browser = await SignedInAsync("streaming");
        using HttpResponseMessage r = await browser.SendAsync(browser.Sign(HttpMethod.Get, "/gateway/core/api/v1/stream/work"), HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        await using Stream body = await r.Content.ReadAsStreamAsync();
        byte[] buffer = new byte[64];
        Assert.True(await body.ReadAsync(buffer) > 0);
        g.Others.Disabled.Add("streaming");
        using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            while (await body.ReadAsync(buffer, patience.Token) > 0)
            {
            }
            throw new IOException("ended");
        });
        Assert.False(patience.IsCancellationRequested, "The answer went on.");
        for (int i = 0; i < 50 && g.Others.StreamsOpen > 0; i++)
        {
            await Task.Delay(100);
        }
        Assert.Equal(0, g.Others.StreamsOpen);
    }

    [Fact]
    public async Task Tokens_are_renewed_once_for_many_requests()
    {
        g.Others.TokenSeconds = 31;
        try
        {
            using Browser browser = await SignedInAsync("renew");
            using Browser two = browser.At(g.Two);
            await Task.Delay(1500);
            g.Others.TokenSeconds = 300;
            int before = g.Others.Refreshes;
            HttpResponseMessage[] all = await Task.WhenAll(Enumerable.Range(0, 12).Select(i => (i % 2 == 0 ? browser : two).GetAsync("/gateway/core/api/v1/things")));
            Assert.All(all, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
            Assert.Equal(1, g.Others.Refreshes - before);
        }
        finally
        {
            g.Others.TokenSeconds = 300;
        }
    }

    [Fact]
    public async Task The_portal_gets_new_tokens_when_the_users_rights_changed()
    {
        using Browser browser = await SignedInAsync("promoted");
        int before = g.Others.Refreshes;
        Assert.Equal(HttpStatusCode.NoContent, (await browser.SendAsync(browser.Sign(HttpMethod.Post, "/gateway/session/refresh"))).StatusCode);
        Assert.Equal(1, g.Others.Refreshes - before);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/gateway/core/api/v1/things")).StatusCode);
        Assert.Equal(1, g.Others.Refreshes - before);
    }

    [Fact]
    public async Task Users_see_and_end_their_own_sessions_and_nobody_elses()
    {
        using Browser laptop = await SignedInAsync("owner"), phone = await SignedInAsync("owner"), stranger = await SignedInAsync("stranger");
        JsonElement[] mine = await ListAsync(laptop);
        Assert.Equal(2, mine.Length);
        string other = mine.Single(s => !s.GetProperty("current").GetBoolean()).GetProperty("id").GetString()!;

        Assert.Equal(HttpStatusCode.NotFound, (await stranger.SendAsync(stranger.Sign(HttpMethod.Delete, "/gateway/session/" + other))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await phone.GetAsync("/gateway/session")).StatusCode);

        Assert.Equal(HttpStatusCode.NoContent, (await laptop.SendAsync(laptop.Sign(HttpMethod.Delete, "/gateway/session/" + other))).StatusCode);
        await RefusedAsync(Rules.SignedOut, phone.GetAsync("/gateway/session"));
        Assert.Single(g.Others.SessionsOf("owner"));

        string cookie = laptop.Cookies[Session];
        Assert.Equal(HttpStatusCode.NoContent, (await laptop.SendAsync(laptop.Sign(HttpMethod.Post, "/gateway/session/sign-out"))).StatusCode);
        Assert.Empty(g.Others.SessionsOf("owner"));
        Assert.DoesNotContain(Session, laptop.Cookies.Keys);
        laptop.Cookies[Session] = cookie;
        await RefusedAsync(Rules.SignedOut, laptop.GetAsync("/gateway/session"));
    }

    [Fact]
    public async Task Signing_out_does_not_pretend_when_the_session_could_not_be_ended()
    {
        using Browser browser = await SignedInAsync("outage");
        g.Others.AuthIsDown = true;
        try
        {
            Assert.Equal(HttpStatusCode.BadGateway, (await browser.SendAsync(browser.Sign(HttpMethod.Post, "/gateway/session/sign-out"))).StatusCode);
        }
        finally
        {
            g.Others.AuthIsDown = false;
        }
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/gateway/session")).StatusCode);
    }

    [Fact]
    public async Task A_sign_in_ends_only_in_the_browser_that_began_it_and_only_once()
    {
        using var attacker = new Browser(g.One);
        using var victim = new Browser(g.One);
        string link = g.Others.SignIn(await attacker.StartAsync(), "attacker");
        await FailsAsync(victim, link);
        await victim.StartAsync();
        await FailsAsync(victim, link);

        using var browser = new Browser(g.One);
        string back = g.Others.SignIn(await browser.StartAsync(), "once");
        string cookie = browser.Cookies[Attempt];
        await FailsAsync(browser, back.Replace("sign-in.test", "other.test", StringComparison.Ordinal));
        browser.Cookies[Attempt] = cookie;
        await FailsAsync(browser, back);

        static async Task FailsAsync(Browser browser, string link)
        {
            using HttpResponseMessage r = await browser.SendAsync(new HttpRequestMessage(HttpMethod.Get, link));
            Assert.Equal("/signed-out?reason=failed", r.Headers.Location!.ToString());
            Assert.DoesNotContain(Session, browser.Cookies.Keys);
        }
    }

    [Theory]
    [InlineData("//evil.test/x", "/")]
    [InlineData("/\\evil.test", "/")]
    [InlineData("https://evil.test", "/")]
    [InlineData("/gateway/session/callback?code=x", "/")]
    [InlineData("/homes\r\nX: y", "/")]
    [InlineData("/w/real-estate?tab=a#b", "/w/real-estate?tab=a#b")]
    public async Task After_the_sign_in_only_a_page_of_the_portal_opens(string asked, string opened)
    {
        using var browser = new Browser(g.One);
        using HttpResponseMessage r = await browser.SendAsync(new HttpRequestMessage(HttpMethod.Get, g.Others.SignIn(await browser.StartAsync(asked), "pages")));
        Assert.Equal(opened, r.Headers.Location!.ToString());
    }

    [Fact]
    public async Task Another_site_can_neither_start_a_sign_in_nor_send_requests()
    {
        using Browser browser = await SignedInAsync("othersite");
        await RefusedAsync(Rules.OtherSite, browser.SendAsync(browser.StartRequest(origin: "https://evil.test")));
        HttpRequestMessage request = browser.Sign(HttpMethod.Get, "/gateway/session");
        request.Headers.Add("Sec-Fetch-Site", "cross-site");
        await RefusedAsync(Rules.OtherSite, browser.SendAsync(request));
    }

    [Fact]
    public async Task Only_a_public_key_of_the_right_kind_is_taken()
    {
        using var browser = new Browser(g.One);
        using var larger = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        foreach (string key in new[] { "", "x", Convert.ToBase64String(new byte[91]), Convert.ToBase64String(larger.ExportSubjectPublicKeyInfo()) })
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await browser.SendAsync(browser.StartRequest(publicKey: key))).StatusCode);
        }
    }

    [Theory]
    [InlineData("/gateway/core/internal/v1/x")]
    [InlineData("/gateway/core/health")]
    [InlineData("/gateway/core/openapi/v1.json")]
    [InlineData("/gateway/auth/internal/v1/exchange")]
    [InlineData("/gateway/core/api/v1/../../internal/v1/x")]
    [InlineData("/gateway/core/API/v1/things")]
    [InlineData("/gateway/houses/api/v1/houses")]
    [InlineData("/gateway/else")]
    public async Task Only_the_paths_for_users_can_be_reached(string target)
    {
        using Browser browser = await SignedInAsync("paths");
        // As typed, a client would shorten the path itself.
        var uri = new Uri(GatewayFixture.Portal + target);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(uri.PathAndQuery)).StatusCode);
    }

    [Fact]
    public async Task Without_a_session_nothing_answers()
    {
        using var browser = new Browser(g.One);
        await RefusedAsync(Rules.SignedOut, browser.GetAsync("/gateway/core/api/v1/things"));
        browser.Cookies[Session] = System.Buffers.Text.Base64Url.EncodeToString(new byte[32]);
        await RefusedAsync(Rules.SignedOut, browser.GetAsync("/gateway/core/api/v1/things"));
        browser.Cookies[Session] = "'; DROP TABLE sessions; --";
        await RefusedAsync(Rules.SignedOut, browser.GetAsync("/gateway/session"));
    }

    [Fact]
    public async Task Only_the_proxy_reaches_the_gateway()
    {
        using var browser = new Browser(g.One);
        foreach (string caller in new[] { ServiceNames.Core, ServiceNames.Messages, TestCaller.Local })
        {
            var request = new HttpRequestMessage(HttpMethod.Get, "/gateway/session");
            request.Headers.Add(TestCaller.Header, caller);
            using HttpResponseMessage r = await browser.SendAsync(request);
            Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
            Assert.Null(Rule(r));
        }
    }

    [Fact]
    public async Task Too_many_requests_are_refused_per_user_and_per_address()
    {
        await using GatewayFixture.Copy strict = g.Start(new() { ["Limits:RequestsPerUser"] = "3", ["Limits:SignInsPerAddress"] = "2" });
        using Browser browser = (await SignedInAsync("busy")).At(strict);
        using Browser calm = (await SignedInAsync("calm")).At(strict);
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/gateway/session")).StatusCode);
        }
        using HttpResponseMessage r = await browser.GetAsync("/gateway/session");
        Assert.Equal(HttpStatusCode.TooManyRequests, r.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await calm.GetAsync("/gateway/session")).StatusCode);

        using var guest = new Browser(strict);
        await guest.StartAsync();
        await guest.StartAsync();
        await RefusedAsync(Rules.TooMany, guest.SendAsync(guest.StartRequest()));
    }

    // The slow one asks for a stream too, and still takes an ordinary place: the address decides, not the request.
    [Theory]
    [InlineData("GET /gateway/core/api/v1/stream/work", "Limits:StreamsAtOnce", Rules.Busy, "/gateway/core/api/v1/things")]
    [InlineData("GET /gateway/core/api/v1/stream/work", "Limits:StreamsAtOncePerAddress", Rules.TooMany, "/gateway/core/api/v1/things")]
    [InlineData("POST /gateway/assist/v1/chat", "Limits:StreamsAtOnce", Rules.Busy, "/gateway/core/api/v1/things")]
    [InlineData("GET /gateway/core/api/v1/slow", "Limits:AtOnce", Rules.Busy, "/gateway/core/api/v1/stream/work")]
    [InlineData("GET /gateway/core/api/v1/slow", "Limits:AtOncePerAddress", Rules.TooMany, "/gateway/core/api/v1/stream/work")]
    public async Task A_full_gateway_refuses_at_once_and_answers_again_when_there_is_room(string slow, string limit, string rule, string other)
    {
        HttpStatusCode status = rule == Rules.Busy ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.TooManyRequests;
        using Browser signedIn = await SignedInAsync("crowd-" + Guid.NewGuid().ToString("N"));
        await using GatewayFixture.Copy small = g.Start(new() { [limit] = "1" });
        using Browser browser = signedIn.At(small);
        Task<HttpResponseMessage> AskAsync(string what)
        {
            string[] parts = what.Split(' ');
            HttpRequestMessage request = browser.Sign(new HttpMethod(parts[0]), parts[1], parts[0] == "POST" ? "{}"u8.ToArray() : null);
            request.Headers.Accept.ParseAdd("text/event-stream");
            return browser.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        }
        using (HttpResponseMessage open = await AskAsync(slow))
        {
            Assert.Equal(HttpStatusCode.OK, open.StatusCode);
            using HttpResponseMessage second = await AskAsync(slow);
            Assert.Equal(status, second.StatusCode);
            Assert.Equal(rule, Rule(second));
            Assert.NotNull(second.Headers.RetryAfter);
            using HttpResponseMessage elsewhere = await AskAsync("GET " + other);
            Assert.Equal(HttpStatusCode.OK, elsewhere.StatusCode);
        }
        HttpStatusCode now = status;
        for (int i = 0; i < 50 && now == status; i++)
        {
            await Task.Delay(100);
            using HttpResponseMessage again = await AskAsync(slow);
            now = again.StatusCode;
        }
        Assert.Equal(HttpStatusCode.OK, now);
    }

    [Fact]
    public async Task A_copy_of_the_database_opens_no_session()
    {
        using Browser browser = await SignedInAsync("stolen");
        await using var db = new NpgsqlConnection(g.Database.As(TestDatabase.Worker));
        await db.OpenAsync();
        await using var command = new NpgsqlCommand("SELECT secret_hash, tokens, (SELECT count(*) FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace AND relpersistence = 'u') FROM sessions WHERE user_id = 'stolen'", db);
        await using NpgsqlDataReader r = await command.ExecuteReaderAsync();
        Assert.True(await r.ReadAsync());
        byte[] hash = r.GetFieldValue<byte[]>(0), tokens = r.GetFieldValue<byte[]>(1);
        Assert.Equal(3, r.GetInt64(2));
        Assert.Equal(SHA256.HashData(System.Buffers.Text.Base64Url.DecodeFromChars(browser.Cookies[Session])), hash);
        string text = System.Text.Encoding.Latin1.GetString(tokens);
        Assert.DoesNotContain("access-", text, StringComparison.Ordinal);
        Assert.DoesNotContain("refresh-", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_users_account_of_the_database_sees_only_the_users_own_sessions()
    {
        using Browser a = await SignedInAsync("rls-a"), b = await SignedInAsync("rls-b");
        await using var db = new NpgsqlConnection(g.Database.As(TestDatabase.User));
        await db.OpenAsync();
        await using var command = new NpgsqlCommand($"SELECT set_config('{RowRules.UserSetting}', 'rls-a', false); SELECT count(*), min(user_id) FROM sessions", db);
        await using NpgsqlDataReader r = await command.ExecuteReaderAsync();
        await r.NextResultAsync();
        await r.ReadAsync();
        Assert.Equal((1L, "rls-a"), (r.GetInt64(0), r.GetString(1)));
    }

    private static async Task<JsonElement[]> ListAsync(Browser browser)
    {
        using HttpResponseMessage r = await browser.GetAsync("/gateway/session/all");
        using JsonDocument json = await JsonDocument.ParseAsync(await r.Content.ReadAsStreamAsync());
        return [.. json.RootElement.EnumerateArray().Select(e => e.Clone())];
    }

    [Fact]
    public async Task A_service_that_wants_a_new_sign_in_is_heard_and_the_browser_is_asked_for_password_and_factor()
    {
        using Browser browser = await SignedInAsync("confirms");
        await RefusedAsync("confirm", browser.SendAsync(browser.Sign(HttpMethod.Delete, "/gateway/core/api/v1/workflows/w")));
        // A service says nothing else in the gateway's name.
        using (HttpResponseMessage other = await browser.SendAsync(browser.Sign(HttpMethod.Delete, "/gateway/core/api/v1/workflows/other")))
        {
            Assert.Null(Rule(other));
        }
        async Task<string> AddressAsync(bool again)
        {
            using HttpResponseMessage r = await browser.SendAsync(browser.StartRequest("/confirmed", again: again));
            return JsonDocument.Parse(await r.Content.ReadAsStringAsync()).RootElement.GetProperty("address").GetString()!;
        }
        Assert.DoesNotContain("prompt", await AddressAsync(false), StringComparison.Ordinal);
        Assert.Contains("&prompt=login", await AddressAsync(true), StringComparison.Ordinal);
    }

    private static HttpRequestMessage Form(string path, string? origin = GatewayFixture.Portal, string text = """{"email":"a@mail.test"}""")
    {
        var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new StringContent(text, System.Text.Encoding.UTF8, "text/plain") };
        if (origin is not null)
        {
            request.Headers.Add("Origin", origin);
        }
        request.Headers.Add("Cookie", "secret=1");
        request.Headers.Add("X-Forwarded-For", "9.9.9.9");
        return request;
    }

    [Fact]
    public async Task Visitors_reach_the_sign_up_and_nothing_else_of_it()
    {
        using var visitor = new Browser(g.One);
        using HttpResponseMessage page = await visitor.SendAsync(new HttpRequestMessage(HttpMethod.Get, "/gateway/sign-up?x=1"));
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        foreach ((string path, string to) in new[] { ("/gateway/sign-up", "/public/v1/sign-up"), ("/gateway/recovery/stop", "/public/v1/recoveries/stop"), ("/gateway/deletion/stop", "/public/v1/departures/stop") })
        {
            using HttpResponseMessage sent = await visitor.SendAsync(Form(path));
            Assert.Equal(HttpStatusCode.BadRequest, sent.StatusCode);
            Assert.Contains("\"no\"", await sent.Content.ReadAsStringAsync(), StringComparison.Ordinal);
            Assert.False(sent.Headers.Contains("Set-Cookie"));
            (string at, string headers, string body, _) = g.Others.Seen.Last(s => s.Path.StartsWith("/public", StringComparison.Ordinal));
            Assert.Equal((to, """{"email":"a@mail.test"}"""), (at, body));
            Assert.All(["Cookie", "9.9.9.9", "Origin"], hidden => Assert.DoesNotContain(hidden, headers, StringComparison.OrdinalIgnoreCase));
            // An answer without content, over the same connection as the next one.
            Assert.Equal(HttpStatusCode.NoContent, (await visitor.SendAsync(Form(path, text: """{"secret":"good"}"""))).StatusCode);
            await RefusedAsync("other-site", visitor.SendAsync(Form(path, "https://evil.test")));
            await RefusedAsync("other-site", visitor.SendAsync(Form(path, null)));
        }
        foreach (string path in new[] { "/gateway/accounts/v1/recoveries", "/gateway/accounts/public/v1/sign-up", "/gateway/accounts/internal/v1/mail" })
        {
            await RefusedAsync("signed-out", visitor.SendAsync(Form(path)));
        }
        using Browser user = await SignedInAsync("visits");
        Assert.Equal(HttpStatusCode.NotFound, (await user.GetAsync("/gateway/accounts/internal/v1/mail")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await user.GetAsync("/gateway/accounts/v1/recoveries")).StatusCode);
    }

    [Fact]
    public async Task Sign_ups_are_counted_and_not_there_where_nobody_offers_them()
    {
        await using GatewayFixture.Copy few = g.Start(new() { ["Limits:SignUpsPerAddress"] = "2" }), none = g.Start(new() { ["Services:Accounts"] = "" });
        using var visitor = new Browser(few);
        for (int i = 0; i < 2; i++)
        {
            Assert.Equal(HttpStatusCode.OK, (await visitor.SendAsync(new HttpRequestMessage(HttpMethod.Get, "/gateway/sign-up"))).StatusCode);
        }
        HttpRequestMessage third = Form("/gateway/sign-up");
        third.Headers.Remove("X-Forwarded-For");
        await RefusedAsync("too-many", visitor.SendAsync(third));
        Assert.Equal(HttpStatusCode.NotFound, (await visitor.At(none).SendAsync(Form("/gateway/sign-up"))).StatusCode);
    }

    [Fact]
    public async Task The_copy_of_the_data_is_whole_or_not_given()
    {
        using var ann = await new Browser(g.One).SignInAsync(g.Others, "copy-ann");
        using HttpResponseMessage used = await ann.SendAsync(ann.Sign(HttpMethod.Post, "/gateway/my-data", """{"secret":"old"}"""u8.ToArray()));
        Assert.Equal(HttpStatusCode.Gone, used.StatusCode);
        using HttpResponseMessage got = await ann.SendAsync(ann.Sign(HttpMethod.Post, "/gateway/my-data", """{"secret":"good"}"""u8.ToArray()));
        Assert.Equal(HttpStatusCode.OK, got.StatusCode);
        Assert.Equal("application/zip", got.Content.Headers.ContentType!.MediaType);
        Assert.Equal("no-store", got.Headers.CacheControl!.ToString());
        using var zip = new System.IO.Compression.ZipArchive(await got.Content.ReadAsStreamAsync());
        string Read(string name)
        {
            using var r = new StreamReader(zip.GetEntry(name)!.Open());
            return r.ReadToEnd();
        }
        Assert.Equal(
            ["Account/Account.csv", "Account/Account.json", "Account/Signed in browsers.csv", "Account/Signed in browsers.json", "Boards and reports/Boards.csv", "Boards and reports/Boards.json",
             "Boards and reports/Reports---.csv", "Boards and reports/Reports---.json", "Read me.txt"],
            zip.Entries.Select(e => e.FullName).Order(StringComparer.Ordinal));
        // A spreadsheet must not run what a guest wrote.
        Assert.Equal("Id,Board name,Parts\r\n1,'=cmd(),\"[1,2]\"\r\n2,\"Μαρία, \"\"x\"\"\nz\",\r\n", Read("Boards and reports/Boards.csv"));
        using JsonDocument boards = JsonDocument.Parse(Read("Boards and reports/Boards.json"));
        Assert.Equal("=cmd()", boards.RootElement[0].GetProperty("boardName").GetString());
        Assert.Contains("copy-ann", Read("Boards and reports/Reports---.json"), StringComparison.Ordinal);
        Assert.Contains("copy-ann@mail.test", Read("Account/Account.csv"), StringComparison.Ordinal);
        // Twice in a minute is enough.
        using HttpResponseMessage again = await ann.SendAsync(ann.Sign(HttpMethod.Post, "/gateway/my-data", """{"secret":"good"}"""u8.ToArray()));
        Assert.Equal(HttpStatusCode.TooManyRequests, again.StatusCode);

        using var broken = await new Browser(g.One).SignInAsync(g.Others, "broken");
        using HttpResponseMessage half = await broken.SendAsync(broken.Sign(HttpMethod.Post, "/gateway/my-data", """{"secret":"good"}"""u8.ToArray()));
        Assert.Equal(HttpStatusCode.BadGateway, half.StatusCode);
        using var stale = await new Browser(g.One).SignInAsync(g.Others, "stale");
        using HttpResponseMessage late = await stale.SendAsync(stale.Sign(HttpMethod.Post, "/gateway/my-data", """{"secret":"good"}"""u8.ToArray()));
        Assert.Equal((HttpStatusCode.Forbidden, "confirm"), (late.StatusCode, late.Headers.GetValues("X-Fbmcp-Refused").Single()));
        // The services' own answers are not to be had without the link.
        using HttpResponseMessage direct = await stale.SendAsync(stale.Sign(HttpMethod.Post, "/gateway/core/api/v1/own-data", []));
        Assert.Equal(HttpStatusCode.NotFound, direct.StatusCode);
    }

    [Fact]
    public async Task Who_left_has_no_session_any_more()
    {
        using var ann = await new Browser(g.One).SignInAsync(g.Others, "left-ann");
        using var bob = await new Browser(g.One).SignInAsync(g.Others, "left-bob");
        await using (AsyncServiceScope scope = g.Two.Services.GetRequiredService<IServiceScopeFactory>().CreateWorkerScope())
        {
            Assert.Null(await scope.ServiceProvider.GetRequiredService<IForgetsPeople>().ForgetAsync("left-ann", default));
        }
        Assert.Equal(HttpStatusCode.Unauthorized, (await ann.SendAsync(ann.Sign(HttpMethod.Get, "/gateway/core/api/v1/x"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await bob.SendAsync(bob.Sign(HttpMethod.Get, "/gateway/core/api/v1/x"))).StatusCode);
    }
}
