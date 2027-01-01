// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth;
using Fbmcp.Auth.Identity;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

// The portal's and the modules' one way to Keycloak: token checks, token exchange, and users and roles.
// It keeps no data of its own.
Fbmcp.Integrity.StartupIntegrity.VerifyOnStartup("fbmcp-a");

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
builder.Configuration.AddJsonFile("appsettings.Local.json", optional: true, reloadOnChange: true);

builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = 256 * 1024);

builder.AddServiceIdentity();

IServiceCollection s = builder.Services;
s.AddProblemDetails();
s.AddMemoryCache();
s.AddSingleton(TimeProvider.System);
s.Configure<KeycloakOptions>(builder.Configuration.GetSection(KeycloakOptions.Section));

KeycloakOptions keycloak = builder.Configuration.GetSection(KeycloakOptions.Section).Get<KeycloakOptions>() ?? new();
if (string.IsNullOrEmpty(keycloak.Authority) && !builder.Environment.IsEnvironment("Testing"))
{
    throw new InvalidOperationException("Keycloak:Authority is not set.");
}

// Keycloak knows fbmcp-a by its certificate, on these connections alone: nobody can sign in as it from outside.
s.AddHttpClient("keycloak-metadata").ToService(ServiceNames.Keycloak);
s.AddSingleton<ITokenValidator, KeycloakTokenValidator>();
s.AddHttpClient<ITokenState, KeycloakTokenState>(http => http.Timeout = TimeSpan.FromSeconds(4)).ToService(ServiceNames.Keycloak);
s.AddTransient<LiveTokens>();
s.AddHttpClient<ITokenExchanger, TokenExchanger>(http => http.Timeout = TimeSpan.FromSeconds(10)).ToService(ServiceNames.Keycloak);
s.AddHttpClient<KeycloakAdminApi>((sp, http) =>
{
    KeycloakOptions o = sp.GetRequiredService<IOptions<KeycloakOptions>>().Value;
    http.BaseAddress = o.ResolvedAdminUrl();
    http.Timeout = TimeSpan.FromSeconds(15);
}).ToService(ServiceNames.Keycloak);
s.AddTransient<IKeycloakAdmin, KeycloakAdminClient>();
s.AddTransient<IKeycloakAccounts, KeycloakAccounts>();

s.AddAuthentication(UserTokenHandler.SchemeName)
    .AddScheme<AuthenticationSchemeOptions, UserTokenHandler>(UserTokenHandler.SchemeName, null);
builder.Services.AddAuthorizationBuilder()
    .AddPermissions(builder.Configuration.SeparateUsers());

OpenApiSetup.Add(s);

WebApplication app = builder.Build();

// The portal comes through the gateway. Each service has rights of its own (CallerRights.cs).
app.UseServiceCallers(new ServiceCallers()
    .AllowLocal("/health")
    .Allow("/v1", ServiceNames.Gateway, ServiceNames.Query, ServiceNames.Admin)
    .Allow("/openapi", ServiceNames.Gateway)
    .Allow("/internal", Rights.Callers));
app.UseExceptionHandler();
app.UseStatusCodePages();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => TypedResults.Ok(new { status = "ok" }));
app.MapOpenApi("/openapi/v1.json").RequireAuthorization(Permissions.DataRead);
Endpoints.Map(app);
AccountEndpoints.Map(app);

await app.RunAsync().ConfigureAwait(false);

/// <summary>The advertised API document, so daph can generate its client from it.</summary>
internal static class OpenApiSetup
{
    public const string Document = "v1";

    public static void Add(IServiceCollection services) =>
        services.AddOpenApi(Document, o => o.AddDocumentTransformer((doc, _, _) =>
        {
            doc.Info = new Microsoft.OpenApi.OpenApiInfo
            {
                Title = "fbmcp-a auth API",
                Version = "1.0.0",
                Description = "The signed-in user's roles, the portal's users, and the roles an admin gives them.",
            };
            // The portal's client is generated from this document: only its own calls belong in it.
            foreach (string path in doc.Paths.Keys.Where(p => !p.StartsWith("/v1/", StringComparison.Ordinal)).ToList())
            {
                doc.Paths.Remove(path);
            }
            return Task.CompletedTask;
        }));
}

/// <summary>The host. Public for WebApplicationFactory in the tests.</summary>
public partial class Program;
