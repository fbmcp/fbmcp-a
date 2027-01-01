// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth;
using Fbmcp.Auth.Database;
using Fbmcp.Auth.Identity;
using Fbmcp.Gateway;
using Fbmcp.Gateway.Data;
using Fbmcp.Gateway.Forwarding;
using Fbmcp.Gateway.Own;
using Fbmcp.Gateway.Requests;
using Fbmcp.Gateway.Sessions;
using Microsoft.Extensions.Options;

// The portal's one way in. It holds the sessions and passes requests on; what a user may do, the services decide.
Fbmcp.Integrity.StartupIntegrity.VerifyOnStartup("fbmcp-gateway");

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
builder.Configuration.AddJsonFile("appsettings.Local.json", optional: true, reloadOnChange: false);
if (DatabaseSetup.IsAsked(args))
{
    await DatabaseSetup.RunAsync<GatewayDbContext>(builder.Configuration, DatabaseRules.All, GatewayDbContext.UsePostgres, o => new(o)).ConfigureAwait(false);
    return;
}
builder.AddServiceIdentity();

IServiceCollection s = builder.Services;
s.AddProblemDetails();
s.AddExceptionHandler<Problems>();
s.AddMemoryCache();
s.AddSingleton(TimeProvider.System);
s.AddFbmcpDatabase<GatewayDbContext>(builder.Configuration, DatabaseRules.All, GatewayDbContext.UsePostgres);

s.AddSingleton(sp => GatewayOptions.Read(sp.GetRequiredService<IConfiguration>()));
s.AddOptions<AuthOptions>().Bind(builder.Configuration.GetSection(AuthOptions.Section));
s.AddHttpClient<AuthApiClient>((sp, http) =>
{
    AuthOptions o = sp.GetRequiredService<IOptions<AuthOptions>>().Value;
    http.BaseAddress = o.ServiceUrl ?? throw new InvalidOperationException("Auth:ServiceUrl is not set.");
    http.Timeout = o.Timeout;
}).ToService(ServiceNames.Auth);
s.AddHttpClient(KeycloakClient.HttpClientName, http => http.Timeout = TimeSpan.FromSeconds(10)).ToService(ServiceNames.Keycloak);
s.AddSingleton<KeycloakClient>();
s.AddTransient<SessionStore>();
s.AddTransient<SignIns>();
s.AddTransient<RequestCheck>();
s.AddSingleton<Limits>();
s.AddSingleton<Room>();
s.AddHostedService<Cleanup>();
s.AddLeavers<Leavers>(builder.Configuration["Services:Accounts"]);
s.AddHttpForwarder();

WebApplication app = builder.Build();
_ = app.Services.GetRequiredService<GatewayOptions>();
_ = app.Services.GetRequiredService<Limits>();
_ = app.Services.GetRequiredService<Room>();
await app.CheckDatabaseAsync().ConfigureAwait(false);

app.UseServiceCallers(new ServiceCallers().AllowLocal("/health").Allow(Paths.Root, ServiceNames.Proxy));
app.UseExceptionHandler();
app.UseRouting();
app.UseWhen(http => http.Request.Path.StartsWithSegments(Paths.Root), portal => portal.UseMiddleware<RequestCheck>());

app.MapGet("/health", () => TypedResults.Ok(new { status = "ok" }));
SessionEndpoints.Map(app);
VisitorEndpoints.Map(app);
MyData.Map(app);
ForwardEndpoints.Map(app);

await app.RunAsync().ConfigureAwait(false);

/// <summary>The host. Public for WebApplicationFactory in the tests.</summary>
public partial class Program;
