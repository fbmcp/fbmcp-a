// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fbmcp.Auth;

/// <summary>Wires a module to fbmcp-a: the <c>Auth</c> settings, the scheme, the policies and the token helpers.</summary>
public static class AuthServiceCollectionExtensions
{
    /// <summary>
    /// Registers token checks through fbmcp-a, the <c>viewer</c>, <c>operator</c> and <c>admin</c> policies, the
    /// token exchange and user names. <paramref name="configure"/> overrides the <c>Auth</c> section, for example the
    /// audience and the MCP challenge scheme.
    /// </summary>
    public static IServiceCollection AddFbmcpAuth(this IServiceCollection services, IConfiguration config, Action<AuthOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(config);
        services.AddOptions<AuthOptions>().Bind(config.GetSection(AuthOptions.Section));
        if (configure is not null)
        {
            services.Configure(configure);
        }
        services.AddOptions<AuthOptions>()
            .Validate(o => o.ServiceUrl is not null, "Auth:ServiceUrl is required (fbmcp-a's address).")
            .Validate(o => o.ServiceSecret.Length > 0, "Auth:ServiceSecret is required (FBMCP_AUTH_SERVICE_SECRET).")
            .Validate(o => o.Audience.Length > 0, "Auth:Audience is required (the audience of this module's tokens).")
            .ValidateOnStart();

        services.AddMemoryCache();
        services.AddHttpContextAccessor();
        services.AddHttpClient<AuthApiClient>((sp, http) =>
        {
            AuthOptions o = sp.GetRequiredService<IOptions<AuthOptions>>().Value;
            http.BaseAddress = o.ServiceUrl;
            http.Timeout = o.Timeout;
        });
        services.AddTransient<IAuthTokenService, AuthTokenService>();

        // The challenge scheme is an option, not a service: read it now, so the MCP servers can keep their own.
        var challenge = new AuthOptions();
        config.GetSection(AuthOptions.Section).Bind(challenge);
        configure?.Invoke(challenge);
        services.AddAuthentication(o =>
            {
                o.DefaultAuthenticateScheme = FbmcpAuthHandler.SchemeName;
                o.DefaultChallengeScheme = challenge.ChallengeScheme ?? FbmcpAuthHandler.SchemeName;
            })
            .AddScheme<AuthenticationSchemeOptions, FbmcpAuthHandler>(FbmcpAuthHandler.SchemeName, null);

        services.AddAuthorizationBuilder()
            .AddPolicy(AuthPolicies.Viewer, p => p.RequireRole(AuthRoles.Viewer, AuthRoles.Operator, AuthRoles.Admin))
            .AddPolicy(AuthPolicies.Operator, p => p.RequireRole(AuthRoles.Operator, AuthRoles.Admin))
            .AddPolicy(AuthPolicies.Admin, p => p.RequireRole(AuthRoles.Admin));
        return services;
    }

    /// <summary>Adds a typed client whose calls carry the current user's token, exchanged for <paramref name="audience"/>.</summary>
    public static IHttpClientBuilder AddFbmcpAuthTokenHandler(this IHttpClientBuilder builder, string audience)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrEmpty(audience);
        return builder.AddHttpMessageHandler(sp => new FbmcpAuthTokenHandler(
            sp.GetRequiredService<IHttpContextAccessor>(), sp.GetRequiredService<AuthApiClient>(), audience));
    }

    /// <summary>The user behind a checked request.</summary>
    public static AuthUser User(this ClaimsPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        string id = principal.FindFirstValue(AuthClaims.Subject) ?? "";
        string name = principal.FindFirstValue(AuthClaims.UserName) is { Length: > 0 } n ? n : id;
        List<string> workspaces = [.. principal.FindAll(AuthClaims.Workspace).Select(c => c.Value).Distinct(StringComparer.OrdinalIgnoreCase)];
        return new AuthUser(
            id,
            name,
            [.. principal.FindAll(AuthClaims.Role).Select(c => c.Value).Distinct(StringComparer.Ordinal)],
            workspaces.Count > 0 ? workspaces : null);
    }
}
