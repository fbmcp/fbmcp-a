// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Fbmcp.Accounts.Data;
using Fbmcp.Accounts.Mail;
using Fbmcp.Accounts.Recoveries;
using Fbmcp.Accounts.SignUps;
using Fbmcp.Auth.Database;
using Fbmcp.Auth.Database.Tests;
using Fbmcp.Auth.Identity;
using Fbmcp.Auth.Tests;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace Fbmcp.Accounts.Tests;

public sealed partial class AccountsTests(AccountsFixture f) : IClassFixture<AccountsFixture>
{
    private readonly HttpClient _http = f.CreateClient();

    private sealed record Page(bool Open, string? TermsVersion, Puzzle? Puzzle);

    private sealed record Listed(Guid Id, string Email, string StartedBy, string? Outcome);

    private static string Solve(Puzzle p)
    {
        for (int n = 0; ; n++)
        {
            string answer = n.ToString(CultureInfo.InvariantCulture);
            if (Puzzles.ZeroBits(SHA256.HashData(Encoding.UTF8.GetBytes(p.Text + "." + answer))) >= p.Bits)
            {
                return answer;
            }
        }
    }

    private async Task<Puzzle> PuzzleAsync() => (await _http.GetFromJsonAsync<Page>("/public/v1/sign-up"))!.Puzzle!;

    private async Task<HttpResponseMessage> SendAsync(string email, string factor = "app", string terms = "1", Puzzle? puzzle = null, string? answer = null)
    {
        puzzle ??= await PuzzleAsync();
        return await _http.PostAsJsonAsync("/public/v1/sign-up", new { email, factor, termsVersion = terms, puzzle = puzzle.Text, answer = answer ?? Solve(puzzle) });
    }

    private static async Task RefusedAsync(string field, Task<HttpResponseMessage> sent)
    {
        using HttpResponseMessage r = await sent;
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.Equal(field, JsonDocument.Parse(await r.Content.ReadAsStringAsync()).RootElement.GetProperty("field").GetString());
    }

    private async Task<T> DbAsync<T>(Func<AccountsDbContext, Task<T>> ask)
    {
        await using AsyncServiceScope scope = f.Services.GetRequiredService<IServiceScopeFactory>().CreateWorkerScope();
        return await ask(scope.ServiceProvider.GetRequiredService<AccountsDbContext>());
    }

    private static string New(string name) => $"{name}-{Guid.NewGuid():N}@mail.test";

    [Fact]
    public async Task Nobody_learns_from_the_answer_whether_an_address_has_an_account()
    {
        string known = New("known"), unknown = New("unknown");
        f.Keycloak.Add(known);
        using HttpResponseMessage a = await SendAsync(known), b = await SendAsync(unknown.ToUpperInvariant(), "passkey");
        Assert.Equal(HttpStatusCode.Accepted, a.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, b.StatusCode);
        Assert.Equal(await a.Content.ReadAsStringAsync(), await b.Content.ReadAsStringAsync());
        // Nothing has been asked yet, so the time of the answer tells nothing either.
        Assert.Null(await f.Keycloak.FindAsync(unknown, default));

        await f.WorkAsync<SignUpWork>();
        await f.WorkAsync<MailSender>();
        Assert.Contains(unknown + " passkey", f.Keycloak.Links);
        Assert.DoesNotContain(f.Keycloak.Links, l => l.StartsWith(known, StringComparison.Ordinal));
        JsonElement told = Assert.Single(f.Brevo.To(known));
        Assert.Contains("already have an account", told.GetProperty("subject").GetString(), StringComparison.Ordinal);
        Assert.Equal("hello@portal.test", told.GetProperty("sender").GetProperty("email").GetString());
    }

    [Fact]
    public async Task A_puzzle_counts_once_and_only_solved_and_unchanged_and_in_time()
    {
        Puzzle puzzle = await PuzzleAsync();
        string answer = Solve(puzzle), wrong = Enumerable.Range(0, 1000).Select(n => "x" + n).First(a => Puzzles.ZeroBits(SHA256.HashData(Encoding.UTF8.GetBytes(puzzle.Text + "." + a))) < puzzle.Bits);
        await RefusedAsync("puzzle", SendAsync(New("bot"), puzzle: puzzle, answer: wrong));
        await RefusedAsync("puzzle", SendAsync(New("bot"), puzzle: puzzle, answer: ""));
        // An easier one that the bot made itself.
        await RefusedAsync("puzzle", SendAsync(New("bot"), puzzle: new Puzzle((puzzle.Text[0] == 'A' ? 'B' : 'A') + puzzle.Text[1..], 1)));
        using (HttpResponseMessage first = await SendAsync(New("person"), puzzle: puzzle, answer: answer))
        {
            Assert.Equal(HttpStatusCode.Accepted, first.StatusCode);
        }
        await RefusedAsync("puzzle", SendAsync(New("bot"), puzzle: puzzle, answer: answer));

        Puzzle late = await PuzzleAsync();
        f.Time.Now += Puzzles.Lasts + TimeSpan.FromSeconds(1);
        await RefusedAsync("puzzle", SendAsync(New("person"), puzzle: late));
    }

    [Theory]
    [InlineData(0, 17)]
    [InlineData(50, 17)]
    [InlineData(51, 18)]
    [InlineData(400, 20)]
    [InlineData(1_000_000, 22)]
    public void Many_sign_ups_make_the_puzzle_harder_but_never_impossible(int lately, int bits) => Assert.Equal(bits, Puzzles.BitsFor(lately));

    [Fact]
    public async Task A_form_with_a_mistake_says_which_and_keeps_the_puzzle()
    {
        Puzzle puzzle = await PuzzleAsync();
        foreach (string bad in new[] { "", "nobody", "a@b", "two@mail.test, three@mail.test", "Name <a@mail.test>", "a b@mail.test", "a@mail.test\r\nBcc: b@mail.test", new string('a', 65) + "@mail.test" })
        {
            await RefusedAsync("email", SendAsync(bad, puzzle: puzzle, answer: "0"));
        }
        await RefusedAsync("factor", SendAsync(New("a"), "sms", puzzle: puzzle, answer: "0"));
        await RefusedAsync("terms", SendAsync(New("a"), terms: "0", puzzle: puzzle, answer: "0"));
        using HttpResponseMessage good = await SendAsync(New("a"), puzzle: puzzle);
        Assert.Equal(HttpStatusCode.Accepted, good.StatusCode);
    }

    [Fact]
    public async Task Signing_up_again_makes_the_earlier_link_useless_until_there_were_too_many()
    {
        string email = New("again");
        var ids = new HashSet<string>();
        for (int i = 0; i < 8; i++)
        {
            (await SendAsync(email)).Dispose();
            await f.WorkAsync<SignUpWork>();
            Assert.True(ids.Add((await f.Keycloak.FindAsync(email, default))!.UserId) == i < 6);
            if (i < 6)
            {
                // Keycloak sends the link through this service, which counts it.
                (await _http.PostAsJsonAsync("/internal/v1/mail", new { to = email, subject = "Link", text = "x" })).Dispose();
            }
        }
        await f.WorkAsync<MailSender>();
        Assert.Equal(6, f.Brevo.To(email).Count);
        Assert.Equal(1, await DbAsync(db => db.SignUps.CountAsync(s => s.UserId != null && ids.Contains(s.UserId))));
    }

    [Fact]
    public async Task An_account_that_an_admin_made_is_not_replaced()
    {
        string email = New("invited");
        Account account = new("invited-" + email, email, false, false);
        f.Keycloak.Users[account.UserId] = account;
        (await SendAsync(email)).Dispose();
        await f.WorkAsync<SignUpWork>();
        Assert.Equal(account, await f.Keycloak.FindAsync(email, default));
    }

    [Fact]
    public async Task Who_never_finishes_is_forgotten_and_who_finishes_stays()
    {
        string slow = New("slow"), quick = New("quick");
        (await SendAsync(slow)).Dispose();
        (await SendAsync(quick)).Dispose();
        await f.WorkAsync<SignUpWork>();
        string id = f.Keycloak.Add(quick).UserId, gone = (await f.Keycloak.FindAsync(slow, default))!.UserId;

        f.Time.Now += Cleanup.ToFinish - TimeSpan.FromMinutes(1);
        await f.WorkAsync<Cleanup>();
        Assert.NotNull(await f.Keycloak.FindAsync(slow, default));
        f.Time.Now += TimeSpan.FromMinutes(2);
        await f.WorkAsync<Cleanup>();
        Assert.Null(await f.Keycloak.FindAsync(slow, default));
        Assert.NotNull(await f.Keycloak.FindAsync(quick, default));
        Assert.False(await DbAsync(db => db.SignUps.AnyAsync(s => s.UserId == gone)));
        SignUp kept = await DbAsync(db => db.SignUps.SingleAsync(s => s.UserId == id));
        Assert.Equal(("1", true, true), (kept.TermsVersion, kept.EmailMark is null, kept.FinishedAt is not null));
    }

    [Fact]
    public async Task Emails_wait_while_the_provider_or_the_sign_in_does_not_answer()
    {
        string known = New("waits"), next = New("next");
        f.Keycloak.Add(known);
        (await SendAsync(known)).Dispose();
        f.Keycloak.IsDown = true;
        await f.WorkAsync<SignUpWork>();
        f.Keycloak.IsDown = false;
        f.Time.Now += TimeSpan.FromMinutes(2);
        await f.WorkAsync<SignUpWork>();

        foreach (HttpStatusCode no in new[] { HttpStatusCode.ServiceUnavailable, HttpStatusCode.Unauthorized, HttpStatusCode.TooManyRequests })
        {
            f.Brevo.Answer = no;
            await f.WorkAsync<MailSender>();
            f.Time.Now += TimeSpan.FromMinutes(31);
        }
        f.Brevo.Answer = HttpStatusCode.Created;
        Assert.Empty(f.Brevo.To(known));
        await f.WorkAsync<MailSender>();
        Assert.Single(f.Brevo.To(known));

        // One that it will never take does not stay in the way, and a link that is too old is not sent.
        (await _http.PostAsJsonAsync("/internal/v1/mail", new { to = next, subject = "Link", text = "x" })).Dispose();
        f.Brevo.Answer = HttpStatusCode.BadRequest;
        await f.WorkAsync<MailSender>();
        f.Brevo.Answer = HttpStatusCode.Created;
        (await _http.PostAsJsonAsync("/internal/v1/mail", new { to = next, subject = "Link", text = "x" })).Dispose();
        f.Time.Now += TimeSpan.FromHours(25);
        await f.WorkAsync<MailSender>();
        Assert.Empty(f.Brevo.To(next));
        Assert.Equal(0, await DbAsync(db => db.Mails.CountAsync()));
    }

    private async Task<string> StartAsync(string email, HttpStatusCode expected = HttpStatusCode.OK)
    {
        using HttpClient admin = f.As("ada", "admin");
        using HttpResponseMessage r = await admin.PostAsJsonAsync("/v1/recoveries", new { email });
        Assert.Equal(expected, r.StatusCode);
        await f.WorkAsync<MailSender>();
        return f.Brevo.To(email).Select(m => Secret().Match(m.GetProperty("textContent").GetString()!).Groups[1].Value).LastOrDefault(s => s.Length > 0) ?? "";
    }

    [GeneratedRegex("https://portal\\.test/stop-recovery#([A-Za-z0-9_-]{43})\\s")]
    private static partial Regex Secret();

    [Fact]
    public async Task A_lost_second_factor_is_removed_after_72_hours_and_a_warning()
    {
        string email = New("lost");
        string id = f.Keycloak.Add(email).UserId;
        Assert.NotEqual("", await StartAsync(email));
        await StartAsync(email, HttpStatusCode.Conflict);

        f.Time.Now += TimeSpan.FromHours(72) - TimeSpan.FromMinutes(1);
        await f.WorkAsync<RecoveryWork>();
        Assert.True(f.Keycloak.Users[id].HasFactor);
        f.Time.Now += TimeSpan.FromMinutes(1);
        f.Keycloak.IsDown = true;
        await f.WorkAsync<RecoveryWork>();
        f.Keycloak.IsDown = false;
        Assert.True(f.Keycloak.Users[id].HasFactor);
        f.Time.Now += TimeSpan.FromMinutes(5);
        await f.WorkAsync<RecoveryWork>();
        Assert.False(f.Keycloak.Users[id].HasFactor);
        Assert.Equal(1, f.Keycloak.Links.Count(l => l == email + " reset"));

        // The link was not used in time: a new one needs no second wait.
        await StartAsync(email);
        await f.WorkAsync<RecoveryWork>();
        Assert.Equal(2, f.Keycloak.Links.Count(l => l == email + " reset"));
        // With a new factor the wait counts again.
        f.Keycloak.Add(email);
        await StartAsync(email);
        await f.WorkAsync<RecoveryWork>();
        Assert.True(f.Keycloak.Users[id].HasFactor);
    }

    [Fact]
    public async Task The_owner_or_an_admin_stops_a_recovery()
    {
        string email = New("thief");
        string id = f.Keycloak.Add(email).UserId;
        string secret = await StartAsync(email);
        Assert.Equal(HttpStatusCode.NotFound, (await _http.PostAsJsonAsync("/public/v1/recoveries/stop", new { secret = secret[..^1] + (secret[^1] == 'A' ? 'B' : 'A') })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _http.PostAsJsonAsync("/public/v1/recoveries/stop", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await _http.PostAsJsonAsync("/public/v1/recoveries/stop", new { secret })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _http.PostAsJsonAsync("/public/v1/recoveries/stop", new { secret })).StatusCode);

        await StartAsync(email);
        using HttpClient admin = f.As("ada", "admin");
        List<Listed> all = [.. (await admin.GetFromJsonAsync<List<Listed>>("/v1/recoveries"))!.Where(r => r.Email == email)];
        Assert.Equal([null, "cancelled-by-user"], all.Select(r => r.Outcome));
        Assert.Equal("ada", all[0].StartedBy);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"/v1/recoveries/{all[0].Id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync($"/v1/recoveries/{all[0].Id}")).StatusCode);
        f.Time.Now += TimeSpan.FromHours(80);
        await f.WorkAsync<RecoveryWork>();
        Assert.True(f.Keycloak.Users[id].HasFactor);
    }

    [Fact]
    public async Task Only_an_admin_starts_a_recovery_and_not_for_an_admin()
    {
        string boss = New("boss");
        f.Keycloak.Add(boss, isAdmin: true);
        await StartAsync(boss, HttpStatusCode.Conflict);
        await StartAsync(New("nobody"), HttpStatusCode.NotFound);
        foreach (string role in new[] { "viewer", "operator" })
        {
            using HttpClient c = f.As("eve", role);
            Assert.Equal(HttpStatusCode.Forbidden, (await c.GetAsync("/v1/recoveries")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await c.PostAsJsonAsync("/v1/recoveries", new { email = boss })).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await c.DeleteAsync($"/v1/recoveries/{Guid.NewGuid()}")).StatusCode);
        }
        Assert.Equal(HttpStatusCode.Unauthorized, (await _http.GetAsync("/v1/recoveries")).StatusCode);
    }

    [Fact]
    public async Task Each_caller_reaches_only_its_own_part()
    {
        async Task<HttpStatusCode> Ask(string caller, string path)
        {
            using var r = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(new { }) };
            r.Headers.Add(TestCaller.Header, caller);
            return (await _http.SendAsync(r)).StatusCode;
        }
        Assert.Equal(HttpStatusCode.BadRequest, await Ask(ServiceNames.Keycloak, "/internal/v1/mail"));
        foreach (string other in new[] { ServiceNames.Gateway, ServiceNames.Auth, ServiceNames.Core, ServiceNames.Proxy, TestCaller.Local })
        {
            Assert.Equal(HttpStatusCode.Forbidden, await Ask(other, "/internal/v1/mail"));
        }
        Assert.Equal(HttpStatusCode.Forbidden, await Ask(ServiceNames.Houses, "/internal/v1/mail"));
        foreach (string other in new[] { ServiceNames.Keycloak, ServiceNames.Gateway, ServiceNames.Messages, ServiceNames.Proxy, TestCaller.Local })
        {
            Assert.Equal(HttpStatusCode.Forbidden, await Ask(other, "/internal/v1/mail/invitation"));
            Assert.Equal(HttpStatusCode.Forbidden, await Ask(other, "/internal/v1/mail/cleanings"));
        }
        foreach (string other in new[] { ServiceNames.Keycloak, ServiceNames.Proxy, ServiceNames.Core, TestCaller.Local })
        {
            Assert.Equal(HttpStatusCode.Forbidden, await Ask(other, "/public/v1/sign-up"));
            Assert.Equal(HttpStatusCode.Forbidden, await Ask(other, "/v1/recoveries"));
        }
    }

    private async Task<HttpStatusCode> HousesAsync(string path, object body)
    {
        using var r = new HttpRequestMessage(HttpMethod.Post, "/internal/v1/mail/" + path) { Content = JsonContent.Create(body) };
        r.Headers.Add(TestCaller.Header, ServiceNames.Houses);
        using HttpResponseMessage answer = await _http.SendAsync(r);
        return answer.StatusCode;
    }

    [Fact]
    public async Task An_invitation_names_nobody_and_holds_the_link()
    {
        string email = New("cleaner"), token = new('A', 43);
        DateTimeOffset until = new(2027, 2, 3, 0, 0, 0, TimeSpan.Zero);
        Assert.Equal(HttpStatusCode.Accepted, await HousesAsync("invitation", new { email, role = "cleaner", token, expiresAt = until }));
        await f.WorkAsync<MailSender>();
        string text = Assert.Single(f.Brevo.To(email)).GetProperty("textContent").GetString()!;
        Assert.Contains("https://portal.test/invitation#" + token, text, StringComparison.Ordinal);
        Assert.Contains("until 3 February 2027", text, StringComparison.Ordinal);
        foreach (object bad in new object[]
                 {
                     new { email = "nobody", role = "cleaner", token, expiresAt = until }, new { email, role = "admin", token, expiresAt = until },
                     new { email, role = "cleaner", token = "<script>", expiresAt = until }, new { email, role = "cleaner", token = new string('/', 43), expiresAt = until },
                 })
        {
            Assert.Equal(HttpStatusCode.BadRequest, await HousesAsync("invitation", bad));
        }
        for (int i = 0; i < 5; i++)
        {
            Assert.Equal(HttpStatusCode.Accepted, await HousesAsync("invitation", new { email, role = "coordinator", token, expiresAt = until }));
        }
        // Who sends it has to know, and the links of the sign-in still go out.
        Assert.Equal(HttpStatusCode.TooManyRequests, await HousesAsync("invitation", new { email, role = "cleaner", token, expiresAt = until }));
        (await _http.PostAsJsonAsync("/internal/v1/mail", new { to = email, subject = "Link", text = "x" })).Dispose();
        await f.WorkAsync<MailSender>();
        Assert.Contains(f.Brevo.To(email), m => m.GetProperty("subject").GetString() == "Link");
    }

    [Fact]
    public async Task Whoever_is_asked_to_own_a_house_reads_what_that_means()
    {
        string email = New("partner"), token = new('Q', 43);
        Assert.Equal(HttpStatusCode.Accepted, await HousesAsync("invitation", new { email, role = "co-owner", token, expiresAt = new DateTimeOffset(2027, 2, 3, 0, 0, 0, TimeSpan.Zero) }));
        await f.WorkAsync<MailSender>();
        string text = Assert.Single(f.Brevo.To(email)).GetProperty("textContent").GetString()!;
        Assert.Contains("own houses together with you", text, StringComparison.Ordinal);
        Assert.Contains("https://portal.test/invitation#" + token, text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(1, 0, 0, 0, 0, 0, "Your cleanings changed", "1 cleaning is new.")]
    [InlineData(0, 2, 1, 0, 0, 0, "Your cleanings changed", "2 cleanings moved to another day.\n\n1 cleaning was cancelled.")]
    [InlineData(0, 0, 0, 1, 0, 0, "Your cleanings changed", "1 cleaning became urgent: the next guest arrives on the same day.")]
    [InlineData(0, 0, 0, 0, 3, 1, "Tomorrow: 3 cleanings", "You have 3 cleanings tomorrow. 1 of them is urgent: the next guest arrives on the same day.")]
    [InlineData(0, 0, 0, 0, 1, 1, "Tomorrow: 1 cleaning", "You have 1 cleaning tomorrow. It is urgent: the next guest arrives on the same day.")]
    [InlineData(0, 0, 0, 0, 2, 2, "Tomorrow: 2 cleanings", "You have 2 cleanings tomorrow. All are urgent: the next guest arrives on the same day.")]
    public async Task Whoever_cleans_gets_numbers_and_no_details(int added, int moved, int cancelled, int urgent, int tomorrow, int tomorrowUrgent, string subject, string expected)
    {
        string email = New("news"), id = f.Keycloak.Add(email).UserId;
        Assert.Equal(HttpStatusCode.Accepted, await HousesAsync("cleanings", new { userId = id, news = new { added, moved, cancelled, urgent, tomorrow, tomorrowUrgent } }));
        await f.WorkAsync<MailSender>();
        JsonElement mail = Assert.Single(f.Brevo.To(email));
        Assert.Equal(subject, mail.GetProperty("subject").GetString());
        Assert.Equal(expected + "\n\nSee the cleanings: https://portal.test/assigned\n", mail.GetProperty("textContent").GetString());
    }

    [Fact]
    public async Task Cleanings_of_nobody_go_nowhere()
    {
        object one = new { added = 1, moved = 0, cancelled = 0, urgent = 0, tomorrow = 0, tomorrowUrgent = 0 };
        Assert.Equal(HttpStatusCode.NotFound, await HousesAsync("cleanings", new { userId = "gone", news = one }));
        Assert.Equal(HttpStatusCode.BadRequest, await HousesAsync("cleanings", new { userId = "gone", news = new { added = 0 } }));
        Assert.Equal(HttpStatusCode.BadRequest, await HousesAsync("cleanings", new { news = one }));
        f.Keycloak.IsDown = true;
        Assert.Equal(HttpStatusCode.BadGateway, await HousesAsync("cleanings", new { userId = "gone", news = one }));
        f.Keycloak.IsDown = false;
    }

    [Fact]
    public async Task Whoever_comes_from_an_invitation_gets_the_account_for_helping()
    {
        string email = New("helper");
        Puzzle puzzle = await PuzzleAsync();
        using HttpResponseMessage r = await _http.PostAsJsonAsync("/public/v1/sign-up", new { email, factor = "app", termsVersion = "1", puzzle = puzzle.Text, answer = Solve(puzzle), invited = true });
        Assert.Equal(HttpStatusCode.Accepted, r.StatusCode);
        await f.WorkAsync<SignUpWork>();
        Assert.Contains(email + " app invited", f.Keycloak.Links);
    }

    [Fact]
    public async Task A_copy_of_the_database_shows_no_address_and_no_link()
    {
        string email = New("private");
        (await SendAsync(email)).Dispose();
        (await _http.PostAsJsonAsync("/internal/v1/mail", new { to = email, subject = "Link", text = "https://sign-in.test/token-of-the-link" })).Dispose();
        f.Keycloak.Add(New("x"));
        Assert.Empty(await f.Database.FilesWithAsync(email));
        Assert.Empty(await f.Database.FilesWithAsync("token-of-the-link"));
        // The check itself finds what is there: the version of the terms is readable.
        await DbAsync(db => db.SignUpRequests.ExecuteUpdateAsync(s => s.SetProperty(r => r.TermsVersion, "readable-version")));
        Assert.NotEmpty(await f.Database.FilesWithAsync("readable-version"));
        await f.WorkAsync<SignUpWork>();
    }

    [Fact]
    public async Task The_users_account_of_the_database_opens_no_table()
    {
        await using var db = new NpgsqlConnection(f.Database.As(TestDatabase.User));
        await db.OpenAsync();
        foreach (string table in new[] { "sign_up_requests", "sign_ups", "mails", "mail_counts", "used_puzzles", "recoveries" })
        {
#pragma warning disable CA2100 // Written here.
            await using var ask = new NpgsqlCommand("SELECT 1 FROM " + table, db);
#pragma warning restore CA2100
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, (await Assert.ThrowsAsync<PostgresException>(() => ask.ExecuteScalarAsync())).SqlState);
        }
    }
}

public sealed class ClosedTests(ClosedFixture f) : IClassFixture<ClosedFixture>
{
    [Fact]
    public async Task Where_sign_up_is_closed_nobody_signs_up()
    {
        using HttpClient http = f.CreateClient();
        JsonElement page = await http.GetFromJsonAsync<JsonElement>("/public/v1/sign-up");
        Assert.False(page.GetProperty("open").GetBoolean());
        Assert.Equal(JsonValueKind.Null, page.GetProperty("puzzle").ValueKind);
        using HttpResponseMessage r = await http.PostAsJsonAsync("/public/v1/sign-up", new { email = "a@mail.test", factor = "app", termsVersion = "1", puzzle = "x", answer = "1" });
        Assert.Equal(HttpStatusCode.NotFound, r.StatusCode);
    }
}
