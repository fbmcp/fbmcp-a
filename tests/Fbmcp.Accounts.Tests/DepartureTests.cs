// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Fbmcp.Accounts.Data;
using Fbmcp.Accounts.Departures;
using Fbmcp.Accounts.Mail;
using Fbmcp.Auth.Database;
using Fbmcp.Auth.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Fbmcp.Accounts.Tests;

public sealed class DepartureTests(AccountsFixture f) : IClassFixture<AccountsFixture>
{
    private static readonly string[] All = [ServiceNames.Gateway, ServiceNames.Core, ServiceNames.Houses, ServiceNames.Messages];

    private sealed record Listed(Guid Id, string? Email, string? StartedBy, string? Outcome, string Step, List<string> WaitsFor);

    private sealed record Own(string? Email, bool Staff, DateTimeOffset? DeletedAt, OwnTermsRead? Terms);

    private sealed record OwnTermsRead(string Version, string? Accepted);

    private (string Name, string Id, string Email, HttpClient Http) Somebody(bool isAdmin = false)
    {
        string name = Guid.NewGuid().ToString("N"), id = "user-" + name, email = name + "@mail.test";
        f.Keycloak.Users[id] = new Account(id, email, true, true, isAdmin, isAdmin);
        return (name, id, email, f.As(name, isAdmin ? "admin" : "viewer"));
    }

    private async Task<string> SecretAsync(string email, string page)
    {
        await f.WorkAsync<MailSender>();
        string body = f.Brevo.To(email)[^1].GetRawText();
        int at = body.LastIndexOf(page + "#", StringComparison.Ordinal) + page.Length + 1;
        return body.Substring(at, 43);
    }

    private async Task<Leaver?> NextAsync(string service)
    {
        f.LeaverService = service;
        // With nothing to do the question is held, so a test looks first.
        await using AsyncServiceScope scope = f.Services.GetRequiredService<IServiceScopeFactory>().CreateWorkerScope();
        DateTimeOffset now = f.Time.Now;
        if (!await scope.ServiceProvider.GetRequiredService<AccountsDbContext>().DepartureParts.AnyAsync(p => p.Service == service && p.DoneAt == null && p.NotBefore <= now))
        {
            return null;
        }
        using HttpClient c = f.CreateClient();
        return await c.GetFromJsonAsync<Leaver>("/internal/v1/leavers/next");
    }

    private async Task AnswerAsync(string service, Guid id, string? waits = null)
    {
        f.LeaverService = service;
        using HttpClient c = f.CreateClient();
        Assert.Equal(HttpStatusCode.NoContent, (await c.PostAsJsonAsync($"/internal/v1/leavers/{id}", new LeaverAnswer(waits))).StatusCode);
        await f.WorkAsync<DepartureWork>();
    }

    private async Task<Listed> ReadAsync(string started)
    {
        using HttpClient admin = f.As("ada", "admin");
        return (await admin.GetFromJsonAsync<List<Listed>>("/v1/departures"))!.First(d => d.Email == started);
    }

    [Fact]
    public async Task An_account_is_deleted_everywhere_step_by_step()
    {
        var (_, id, email, http) = Somebody();
        Assert.Null((await http.GetFromJsonAsync<Own>("/v1/account"))!.DeletedAt);
        Assert.Equal(HttpStatusCode.NoContent, (await http.PostAsync("/v1/account/deletion", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await http.PostAsync("/v1/account/deletion", null)).StatusCode);
        Assert.Equal(f.Time.Now + TimeSpan.FromHours(72), (await http.GetFromJsonAsync<Own>("/v1/account"))!.DeletedAt);
        Assert.Equal(HttpStatusCode.NoContent, (await http.PostAsJsonAsync("/v1/account/terms", new { version = "1" })).StatusCode);

        await f.WorkAsync<DepartureWork>();
        Assert.False(f.Keycloak.Closed.ContainsKey(id));
        f.Time.Now += TimeSpan.FromHours(73);

        // Neither the sign-in nor the key service answers: nothing is skipped.
        f.Keycloak.IsDown = true;
        await f.WorkAsync<DepartureWork>();
        Assert.Equal("waiting", (await ReadAsync(email)).Step);
        f.Keycloak.IsDown = false;
        f.Left.IsDown = true;
        f.Time.Now += TimeSpan.FromHours(1);
        await f.WorkAsync<DepartureWork>();
        Assert.Equal("closing", (await ReadAsync(email)).Step);
        Assert.True(f.Keycloak.Closed.ContainsKey(id));
        Assert.DoesNotContain(id, f.Left.Destroyed);
        f.Left.IsDown = false;
        f.Time.Now += TimeSpan.FromHours(1);
        await f.WorkAsync<DepartureWork>();
        Assert.Contains(id, f.Left.Left.Keys);

        // From here on nobody can stop it.
        Assert.Equal(HttpStatusCode.NotFound, (await http.DeleteAsync("/v1/account/deletion")).StatusCode);
        Assert.Null(await NextAsync(ServiceNames.Houses));
        f.Time.Now += DepartureWork.TokensEnd;
        Leaver? leaver = await NextAsync(ServiceNames.Houses);
        Assert.Equal(id, leaver!.UserId);
        Assert.Null(await NextAsync(ServiceNames.Messages));
        await AnswerAsync(ServiceNames.Houses, leaver.Id, "the booking platforms");
        Assert.Null(await NextAsync(ServiceNames.Houses));
        Assert.Contains($"{ServiceNames.Houses}: the booking platforms", (await ReadAsync(email)).WaitsFor);
        await AnswerAsync(ServiceNames.Gateway, leaver.Id);
        await AnswerAsync(ServiceNames.Core, leaver.Id);
        Assert.Null(await NextAsync(ServiceNames.Messages));
        f.Time.Now += LeaverEndpoints.AskAgain;
        Assert.NotNull(await NextAsync(ServiceNames.Houses));
        await AnswerAsync(ServiceNames.Houses, leaver.Id);

        // The messages go after the houses, and an hour later everything is looked through again.
        Assert.NotNull(await NextAsync(ServiceNames.Messages));
        await AnswerAsync(ServiceNames.Messages, leaver.Id);
        Assert.Equal("again", (await ReadAsync(email)).Step);
        Assert.Null(await NextAsync(ServiceNames.Houses));
        f.Time.Now += DepartureWork.BeforeAgain;
        foreach (string service in All)
        {
            Assert.DoesNotContain(id, f.Left.Destroyed);
            Assert.NotNull(await NextAsync(service));
            await AnswerAsync(service, leaver.Id);
        }
        Assert.Contains(id, f.Left.Destroyed);
        Assert.False(f.Keycloak.Users.ContainsKey(id));
        await f.WorkAsync<MailSender>();
        Assert.Contains("was deleted", f.Brevo.To(email)[^1].GetProperty("subject").GetString(), StringComparison.Ordinal);

        Assert.DoesNotContain(f.Brevo.Forgot, p => p.Contains(email, StringComparison.Ordinal));
        f.Time.Now += DepartureWork.BeforeMailProvider;
        await f.WorkAsync<DepartureWork>();
        Assert.Equal(["/v3/smtp/log/" + email, "/v3/contacts/" + email], f.Brevo.Forgot.Where(p => p.Contains(email, StringComparison.Ordinal)));
        await f.WorkAsync<Cleanup>();
        await using AsyncServiceScope scope = f.Services.GetRequiredService<IServiceScopeFactory>().CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        Departure done = await db.Departures.SingleAsync(d => d.UserId == id);
        Assert.Equal((DepartureOutcomes.Done, null), (done.Outcome, done.Email));
        Assert.False(await db.Agreements.AnyAsync(a => a.UserId == id));
    }

    [Fact]
    public async Task The_keys_of_houses_that_nobody_owns_any_more_go_too_and_never_those_of_a_person()
    {
        var (_, id, email, http) = Somebody();
        var (_, other, _, _) = Somebody();
        string person = Guid.NewGuid().ToString(), shared = Guid.NewGuid().ToString(), late = Guid.NewGuid().ToString();
        f.Keycloak.Users[person] = new Account(person, person + "@mail.test", true, true, false, false);
        await http.PostAsync("/v1/account/deletion", null);
        f.Time.Now += TimeSpan.FromHours(73);
        await f.WorkAsync<DepartureWork>();
        f.Time.Now += DepartureWork.TokensEnd;
        Leaver leaver = (await NextAsync(ServiceNames.Houses))!;
        async Task<bool> Tell(string service, params string[] ended)
        {
            f.LeaverService = service;
            using HttpClient c = f.CreateClient();
            try
            {
                return (await c.PostAsJsonAsync($"/internal/v1/leavers/{leaver.Id}", new LeaverAnswer(null, ended))).IsSuccessStatusCode;
            }
            catch (InvalidOperationException)
            {
                // The test's server hands the failure over as it is.
                return false;
            }
        }

        // Another service has no such owners, and no service can name a person.
        Assert.True(await Tell(ServiceNames.Core, late));
        Assert.False(await Tell(ServiceNames.Houses, person));
        Assert.DoesNotContain(person, f.Left.Destroyed);
        Assert.NotNull(await NextAsync(ServiceNames.Houses));
        f.Left.IsDown = true;
        Assert.False(await Tell(ServiceNames.Houses, shared));
        f.Left.IsDown = false;
        Assert.NotNull(await NextAsync(ServiceNames.Houses));
        Assert.True(await Tell(ServiceNames.Houses, shared, other));
        Assert.Contains(shared, f.Left.Destroyed);
        // Told already: nothing more is destroyed for this departure.
        Assert.True(await Tell(ServiceNames.Houses, late));
        Assert.DoesNotContain(late, f.Left.Destroyed);
        Assert.DoesNotContain(other, f.Left.Destroyed);
        Assert.NotEmpty(id + email);
    }

    [Fact]
    public async Task The_link_the_user_or_an_admin_stops_it_in_time()
    {
        var (_, id, email, http) = Somebody();
        await http.PostAsync("/v1/account/deletion", null);
        string secret = await SecretAsync(email, "/stop-deletion");
        using HttpClient visitor = f.CreateClient();
        Assert.Equal(HttpStatusCode.NotFound, (await visitor.PostAsJsonAsync("/public/v1/departures/stop", new { secret = new string('A', 43) })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await visitor.PostAsJsonAsync("/public/v1/departures/stop", new { secret })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await visitor.PostAsJsonAsync("/public/v1/departures/stop", new { secret })).StatusCode);

        await http.PostAsync("/v1/account/deletion", null);
        var (_, _, _, other) = Somebody();
        Assert.Equal(HttpStatusCode.NotFound, (await other.DeleteAsync("/v1/account/deletion")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await http.DeleteAsync("/v1/account/deletion")).StatusCode);

        using HttpClient admin = f.As("ada", "admin");
        Assert.Equal(HttpStatusCode.NoContent, (await admin.PostAsJsonAsync("/v1/departures", new { email })).StatusCode);
        Listed listed = await ReadAsync(email);
        Assert.Equal(("ada", null, "waiting"), (listed.StartedBy, listed.Outcome, listed.Step));
        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"/v1/departures/{listed.Id}")).StatusCode);
        f.Time.Now += TimeSpan.FromHours(100);
        await f.WorkAsync<DepartureWork>();
        Assert.False(f.Keycloak.Closed.ContainsKey(id));
    }

    [Fact]
    public async Task Staff_are_not_deleted_and_only_admins_see_who_is()
    {
        var (_, _, email, http) = Somebody(isAdmin: true);
        Assert.Equal(HttpStatusCode.Conflict, (await http.PostAsync("/v1/account/deletion", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await http.PostAsJsonAsync("/v1/departures", new { email })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await http.PostAsJsonAsync("/v1/departures", new { email = "nobody@mail.test" })).StatusCode);
        var (_, _, _, viewer) = Somebody();
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.GetAsync("/v1/departures")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsJsonAsync("/v1/departures", new { email })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.DeleteAsync($"/v1/departures/{Guid.NewGuid()}")).StatusCode);

        // Who became an admin while it waited stays.
        var (_, id, _, later) = Somebody();
        await later.PostAsync("/v1/account/deletion", null);
        f.Keycloak.Users[id] = f.Keycloak.Users[id] with { IsStaff = true };
        f.Time.Now += TimeSpan.FromHours(73);
        await f.WorkAsync<DepartureWork>();
        Assert.False(f.Keycloak.Closed.ContainsKey(id));
    }

    [Fact]
    public async Task The_link_to_the_data_works_once_in_time_and_for_its_user_alone()
    {
        var (_, _, email, http) = Somebody();
        var (_, _, _, other) = Somebody();
        Assert.Equal(HttpStatusCode.Accepted, (await http.PostAsync("/v1/account/data-link", null)).StatusCode);
        string first = await SecretAsync(email, "/my-data");
        await http.PostAsync("/v1/account/data-link", null);
        string second = await SecretAsync(email, "/my-data");
        Assert.NotEqual(first, second);
        Assert.Equal(HttpStatusCode.Gone, (await http.PostAsJsonAsync("/v1/account/data", new { secret = first })).StatusCode);
        Assert.Equal(HttpStatusCode.Gone, (await other.PostAsJsonAsync("/v1/account/data", new { secret = second })).StatusCode);
        await http.PostAsJsonAsync("/v1/account/terms", new { version = "1" });
        f.Keycloak.IsDown = true;
        Assert.False((await http.PostAsJsonAsync("/v1/account/data", new { secret = second })).IsSuccessStatusCode);
        f.Keycloak.IsDown = false;
        using HttpResponseMessage got = await http.PostAsJsonAsync("/v1/account/data", new { secret = second });
        Assert.Equal(OwnDataEndpoints.ContentType, got.Content.Headers.ContentType!.MediaType);
        OwnRow[] rows = [.. (await got.Content.ReadAsStringAsync()).Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => JsonSerializer.Deserialize<OwnRow>(l, JsonSerializerOptions.Web)!)];
        Assert.Equal(["Account", "Terms you agreed to", "Log of your sign-ins"], rows.Select(r => r.Part));
        Assert.Equal("203.0.113.7", rows[2].Row["internetAddress"]!.GetValue<string>());
        Assert.Equal(email, rows[0].Row["email"]!.GetValue<string>());
        Assert.Equal(HttpStatusCode.Gone, (await http.PostAsJsonAsync("/v1/account/data", new { secret = second })).StatusCode);

        f.Time.Now += TimeSpan.FromHours(2);
        await http.PostAsync("/v1/account/data-link", null);
        string late = await SecretAsync(email, "/my-data");
        f.Time.Now += TimeSpan.FromMinutes(61);
        Assert.Equal(HttpStatusCode.Gone, (await http.PostAsJsonAsync("/v1/account/data", new { secret = late })).StatusCode);
    }

    [Fact]
    public async Task Only_the_terms_that_count_now_can_be_agreed_to()
    {
        var (_, _, _, http) = Somebody();
        Assert.Equal(new OwnTermsRead("1", null), (await http.GetFromJsonAsync<Own>("/v1/account"))!.Terms);
        Assert.Equal(HttpStatusCode.Conflict, (await http.PostAsJsonAsync("/v1/account/terms", new { version = "0" })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await http.PostAsJsonAsync("/v1/account/terms", new { version = "1" })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await http.PostAsJsonAsync("/v1/account/terms", new { version = "1" })).StatusCode);
        Assert.Equal(new OwnTermsRead("1", "1"), (await http.GetFromJsonAsync<Own>("/v1/account"))!.Terms);
    }

    [Fact]
    public async Task Who_comes_back_with_a_backup_is_deleted_again()
    {
        var (_, id, email, http) = Somebody();
        // The backup was made while it still waited.
        await http.PostAsync("/v1/account/deletion", null);
        f.Left.Left[id] = new DateOnly(2027, 1, 4);
        Assert.Contains(id, (await (f.CreateClient()).GetFromJsonAsync<List<string>>("/internal/v1/leavers/lately"))!);
        await f.WorkAsync<LeftAgain>();
        await f.WorkAsync<DepartureWork>();
        Assert.True(f.Keycloak.Closed.ContainsKey(id));
        Assert.Contains(id, f.Left.Destroyed);
        // The one that is under way is not started twice.
        await f.WorkAsync<LeftAgain>();
        await using AsyncServiceScope scope = f.Services.GetRequiredService<IServiceScopeFactory>().CreateWorkerScope();
        Assert.Equal(DepartureStep.Forgetting, (await scope.ServiceProvider.GetRequiredService<AccountsDbContext>().Departures.SingleAsync(d => d.UserId == id)).Step);
        await scope.ServiceProvider.GetRequiredService<AccountsDbContext>().Departures.Where(d => d.UserId == id).ExecuteDeleteAsync();
        f.Left.Left.Clear();
        Assert.NotEmpty(email);
    }
}
