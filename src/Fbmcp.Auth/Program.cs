// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Claims;
using Fbmcp.Auth;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;

// The portal's and the modules' one way to Keycloak: token checks, token exchange, and users and roles
// (docs/architecture.md). It keeps no data of its own.
Fbmcp.Integrity.StartupIntegrity.VerifyOnStartup("fbmcp-a");

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
// A Windows service starts in System32: settings files are read next to the program instead.
builder.Configuration.AddJsonFile("appsettings.Local.json", optional: true, reloadOnChange: true);
builder.Host.UseWindowsService(o => o.ServiceName = "fbmcp-a");

builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = 256 * 1024);

IServiceCollection s = builder.Services;
s.AddProblemDetails();
s.AddMemoryCache();
s.AddSingleton(TimeProvider.System);
s.Configure<KeycloakOptions>(builder.Configuration.GetSection(KeycloakOptions.Section));
s.AddOptions<ServiceAuthOptions>().Bind(builder.Configuration.GetSection(ServiceAuthOptions.Section))
    .Validate(o => o.ServiceSecret.Length > 0, "Auth:ServiceSecret is required (FBMCP_AUTH_SERVICE_SECRET).")
    .ValidateOnStart();

KeycloakOptions keycloak = builder.Configuration.GetSection(KeycloakOptions.Section).Get<KeycloakOptions>() ?? new();
if (string.IsNullOrEmpty(keycloak.Authority) && !builder.Environment.IsEnvironment("Testing"))
{
    throw new InvalidOperationException("Keycloak:Authority is not set.");
}

s.AddHttpClient();
s.AddHttpClient("keycloak-metadata");
s.AddHttpClient("keycloak-exchange");
s.AddSingleton<ITokenValidator, KeycloakTokenValidator>();
s.AddTransient<ITokenExchanger, TokenExchanger>();
s.AddHttpClient<IKeycloakAdmin, KeycloakAdminClient>((sp, http) =>
{
    KeycloakOptions o = sp.GetRequiredService<IOptions<KeycloakOptions>>().Value;
    http.BaseAddress = o.ResolvedAdminUrl();
    http.Timeout = TimeSpan.FromSeconds(15);
});

// Incoming portal tokens: daph's carries fbmcp-c as its audience, so any of the realm's services is accepted.
// Roles are client roles of fbmcp-a, read from resource_access (docs/architecture.md).
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
{
    if (!string.IsNullOrEmpty(keycloak.Authority))
    {
        options.Authority = keycloak.Authority;
    }
    if (!string.IsNullOrEmpty(keycloak.MetadataAddress))
    {
        options.MetadataAddress = keycloak.MetadataAddress;
    }
    options.RequireHttpsMetadata = keycloak.RequireHttpsMetadata;
    options.MapInboundClaims = false;
    options.TokenValidationParameters.ValidIssuer = keycloak.Authority;
    options.TokenValidationParameters.ValidAudiences = keycloak.Audiences;
    options.TokenValidationParameters.NameClaimType = AuthClaims.UserName;
    options.TokenValidationParameters.RoleClaimType = AuthClaims.Role;
    options.Events = new JwtBearerEvents
    {
        OnTokenValidated = ctx =>
        {
            if (ctx.Principal?.Identity is ClaimsIdentity id)
            {
                foreach (string role in KeycloakRoles.Of(id.FindFirst("resource_access")?.Value, keycloak.RolesClient))
                {
                    id.AddClaim(new Claim(AuthClaims.Role, role));
                }
            }
            return Task.CompletedTask;
        },
    };
});
builder.Services.AddAuthorizationBuilder()
    .AddPolicy(AuthPolicies.Operator, p => p.RequireRole(AuthRoles.Operator, AuthRoles.Admin))
    .AddPolicy(AuthPolicies.Admin, p => p.RequireRole(AuthRoles.Admin));

// The portals call /v1 from their own origins. Only /v1 allows CORS; /internal/v1 is server-to-server.
// One entry may hold several origins separated by commas, so one setting (PORTAL_URLS) can list every portal.
string[] origins =
[
    .. (builder.Configuration.GetSection("Cors:Origins").Get<string[]>() ?? [])
        .SelectMany(o => (o ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        .Select(o => o.TrimEnd('/'))
        .Distinct(StringComparer.OrdinalIgnoreCase),
];
s.AddCors(o => o.AddPolicy("portal", p => p.WithOrigins(origins).AllowAnyHeader().AllowAnyMethod()));

OpenApiSetup.Add(s);

WebApplication app = builder.Build();

app.UseExceptionHandler();
app.UseStatusCodePages();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => TypedResults.Ok(new { status = "ok" }));
app.MapOpenApi("/openapi/v1.json").RequireAuthorization();
Endpoints.Map(app);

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
