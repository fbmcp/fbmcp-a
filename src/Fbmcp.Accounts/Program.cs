// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Accounts;
using Fbmcp.Accounts.Data;
using Fbmcp.Accounts.Departures;
using Fbmcp.Accounts.Mail;
using Fbmcp.Accounts.Own;
using Fbmcp.Accounts.Recoveries;
using Fbmcp.Accounts.SignUps;
using Fbmcp.Auth;
using Fbmcp.Auth.Database;
using Fbmcp.Auth.Identity;
using Fbmcp.Auth.Keys;
using Microsoft.Extensions.Options;

// How people get an account of their own, and get back into it. It alone may reach the mail provider, and it opens no data of anybody.
Fbmcp.Integrity.StartupIntegrity.VerifyOnStartup("fbmcp-accounts");

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
builder.Configuration.AddJsonFile("appsettings.Local.json", optional: true, reloadOnChange: false);
if (DatabaseSetup.IsAsked(args))
{
    await DatabaseSetup.RunAsync<AccountsDbContext>(builder.Configuration, DatabaseRules.All, AccountsDbContext.UsePostgres, o => new(o)).ConfigureAwait(false);
    return;
}
builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = 256 * 1024);
builder.AddServiceIdentity();

IServiceCollection s = builder.Services;
s.AddProblemDetails();
s.AddSingleton(TimeProvider.System);
s.AddFbmcpDatabase<AccountsDbContext>(builder.Configuration, DatabaseRules.All, AccountsDbContext.UsePostgres);
s.AddFbmcpAuth(builder.Configuration);
s.AddSingleton(sp => AccountsOptions.Read(sp.GetRequiredService<IConfiguration>()));
s.AddSingleton<Secrets>();
s.AddHttpClient<IAccounts, KeycloakAccounts>((sp, http) =>
{
    http.BaseAddress = sp.GetRequiredService<IOptions<AuthOptions>>().Value.ServiceUrl;
    // It asks Keycloak several times for one answer.
    http.Timeout = TimeSpan.FromSeconds(30);
}).ToService(ServiceNames.Auth);
// The provider proves itself as any website does and learns nothing about the installation.
s.AddHttpClient<Brevo>(http => http.Timeout = TimeSpan.FromSeconds(20)).ToModelServers();
s.AddSingleton<MailTexts>();
s.AddTransient<MailQueue>();
s.AddTransient<Puzzles>();
s.AddTransient<Recoveries>();
s.AddTransient<Departures>();
s.AddTransient<OwnAccounts>();
s.AddSingleton<LeaverBells>();
s.AddSingleton(_ => KeyStoreOptions.Read(builder.Configuration));
s.AddSingleton<KeyStore>();
s.AddSingleton<ILeftLately, LeftLately>();
Work<MailSender>();
Work<SignUpWork>();
Work<RecoveryWork>();
Work<DepartureWork>();
Work<LeftAgain>();
Work<Cleanup>();

WebApplication app = builder.Build();
_ = app.Services.GetRequiredService<AccountsOptions>();
_ = app.Services.GetRequiredService<Brevo>();
await app.CheckDatabaseAsync().ConfigureAwait(false);

app.UseServiceCallers(new ServiceCallers()
    .AllowLocal("/health")
    .Allow("/public", ServiceNames.Gateway)
    .Allow("/v1", ServiceNames.Gateway)
    .Allow(Paths.Mail, ServiceNames.Keycloak)
    .Allow(Paths.Leavers, ServiceNames.Gateway, ServiceNames.Core, ServiceNames.Houses, ServiceNames.Messages)
    .Allow(Paths.Invitation, ServiceNames.Houses)
    .Allow(Paths.Cleanings, ServiceNames.Houses));
app.UseExceptionHandler();
app.UseStatusCodePages();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => TypedResults.Ok(new { status = "ok" }));
SignUpEndpoints.Map(app);
RecoveryEndpoints.Map(app);
DepartureEndpoints.Map(app);
LeaverEndpoints.Map(app);
OwnEndpoints.Map(app);
MailEndpoints.Map(app);

await app.RunAsync().ConfigureAwait(false);

void Work<TWork>() where TWork : class, IWork
{
    s.AddSingleton<Bell<TWork>>();
    s.AddTransient<TWork>();
    s.AddHostedService<WorkLoop<TWork>>();
}

/// <summary>The host. Public for WebApplicationFactory in the tests.</summary>
public partial class Program;

internal static class Paths
{
    /// <summary>For visitors who are not signed in. The gateway passes these on without a session.</summary>
    public const string SignUp = "/public/v1/sign-up", StopRecovery = "/public/v1/recoveries/stop", StopDeparture = "/public/v1/departures/stop";

    /// <summary>Where the services fetch whom they have to forget.</summary>
    public const string Leavers = "/internal/v1/leavers";

    public const string Mail = "/internal/v1/mail";

    /// <summary>Emails whose text is written here, from what the houses service says happened.</summary>
    public const string Invitation = Mail + "/invitation", Cleanings = Mail + "/cleanings";
}
