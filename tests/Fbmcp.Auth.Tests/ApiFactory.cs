// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Fbmcp.Auth;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Fbmcp.Auth.Tests;

/// <summary>Tokens signed with a test key, in the shape Keycloak sends them.</summary>
public static class TestAuth
{
    public const string Issuer = "https://keycloak.test/realms/fbmcp";
    public const string Secret = "fbmcp-a-tests-shared-secret";
    public const string RolesClient = "fbmcp-a";

    public static readonly SymmetricSecurityKey Key = new(Encoding.UTF8.GetBytes("fbmcp-a-integration-tests-signing-key-0123456789"));

    public static string Token(string user, string[] roles, string audience, string? rolesClient = RolesClient)
    {
        var claims = new Dictionary<string, object>
        {
            ["resource_access"] = JsonSerializer.SerializeToElement(new Dictionary<string, object>
            {
                [rolesClient ?? RolesClient] = new { roles },
            }),
        };
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = audience,
            Expires = DateTime.UtcNow.AddHours(1),
            SigningCredentials = new SigningCredentials(Key, SecurityAlgorithms.HmacSha256),
            Subject = new ClaimsIdentity([new Claim("sub", "user-" + user), new Claim("preferred_username", user)]),
            Claims = claims,
        });
    }
}

/// <summary>The real token checks, against the test key instead of Keycloak's metadata.</summary>
internal sealed class TestTokenValidator : ITokenValidator
{
    public async Task<AuthUser?> ValidateAsync(string token, string audience, CancellationToken ct)
    {
        TokenValidationResult result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = TestAuth.Issuer,
            ValidateAudience = true,
            ValidAudience = audience,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromMinutes(1),
            IssuerSigningKey = TestAuth.Key,
        }).ConfigureAwait(false);
        if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt)
        {
            return null;
        }
        string sub = jwt.GetClaim("sub")?.Value ?? "";
        return new AuthUser(sub, jwt.GetClaim("preferred_username")?.Value ?? sub,
            KeycloakRoles.Of(jwt.GetClaim("resource_access")?.Value, TestAuth.RolesClient, "fbmcp-c"));
    }
}

/// <summary>Keycloak's users and roles, in memory, for the admin API.</summary>
internal sealed class FakeAdmin : IKeycloakAdmin
{
    private readonly ConcurrentDictionary<string, string> _names = new(StringComparer.Ordinal)
    {
        ["user-alice"] = "alice",
        ["user-bob"] = "bob",
        ["user-carol"] = "carol",
        ["user-dave"] = "dave",
    };

    private readonly ConcurrentDictionary<string, HashSet<string>> _roles = new(StringComparer.Ordinal)
    {
        ["user-alice"] = [AuthRoles.Admin],
        ["user-bob"] = [AuthRoles.Viewer],
        ["user-carol"] = [AuthRoles.Operator],
        ["user-dave"] = [AuthRoles.Viewer],
    };

    public Task<IReadOnlyList<AuthUserName>> SearchUsersAsync(string? query, int max, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<AuthUserName>>([.. _names
            .Where(u => string.IsNullOrWhiteSpace(query) || u.Value.Contains(query.Trim(), StringComparison.OrdinalIgnoreCase))
            .OrderBy(u => u.Value, StringComparer.Ordinal).Take(Math.Clamp(max, 1, 100))
            .Select(u => new AuthUserName(u.Key, u.Value))]);

    public Task<IReadOnlyList<AuthUserName>> UserNamesAsync(IReadOnlyCollection<string> ids, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<AuthUserName>>([.. ids
            .Where(id => _names.ContainsKey(id))
            .Distinct(StringComparer.Ordinal)
            .Select(id => new AuthUserName(id, _names[id]))]);

    public Task<IReadOnlyList<string>> RolesAsync(string userId, CancellationToken ct)
    {
        if (!_names.ContainsKey(userId))
        {
            throw new KeycloakAdminException("no such user", System.Net.HttpStatusCode.NotFound);
        }
        return Task.FromResult<IReadOnlyList<string>>([.. AuthRoles.All.Where(r => _roles.TryGetValue(userId, out HashSet<string>? set) && set.Contains(r))]);
    }

    public Task SetRolesAsync(string userId, IReadOnlyCollection<string> roles, CancellationToken ct)
    {
        if (!_names.ContainsKey(userId))
        {
            throw new KeycloakAdminException("no such user", System.Net.HttpStatusCode.NotFound);
        }
        _roles[userId] = [.. roles.Where(AuthRoles.IsKnown)];
        return Task.CompletedTask;
    }
}

internal sealed class FakeExchanger : ITokenExchanger
{
    public Task<(string AccessToken, int ExpiresIn)> ExchangeAsync(string subjectToken, string audience, CancellationToken ct) =>
        Task.FromResult(($"exchanged-for-{audience}", 300));
}

/// <summary>fbmcp-a on its own: no Keycloak and no network.</summary>
public sealed class ApiFactory : WebApplicationFactory<Program>
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseSetting("Keycloak:Authority", TestAuth.Issuer);
        builder.UseSetting("Keycloak:RequireHttpsMetadata", "false");
        builder.UseSetting("Auth:ServiceSecret", TestAuth.Secret);
        builder.UseSetting("Cors:Origins:0", "https://portal.example");
        builder.ConfigureServices(s =>
        {
            s.RemoveAll<ITokenValidator>();
            s.AddSingleton<ITokenValidator, TestTokenValidator>();
            s.RemoveAll<IKeycloakAdmin>();
            s.AddSingleton<IKeycloakAdmin, FakeAdmin>();
            s.RemoveAll<ITokenExchanger>();
            s.AddSingleton<ITokenExchanger, FakeExchanger>();
            s.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o =>
            {
                o.Authority = null;
                o.Configuration = new OpenIdConnectConfiguration { Issuer = TestAuth.Issuer };
                o.TokenValidationParameters.ValidIssuer = TestAuth.Issuer;
                o.TokenValidationParameters.IssuerSigningKey = TestAuth.Key;
                o.TokenValidationParameters.ValidAudiences = ["fbmcp-c", "fbmcp-assist", "fbmcp-a", "fbmcp-mcp", "fbmcp-admin"];
            });
        });
    }

    /// <summary>A client with a portal token (audience fbmcp-c, like daph's) carrying these roles.</summary>
    public HttpClient PortalClient(params string[] roles) => ClientFor("alice", roles);

    public HttpClient ClientFor(string user, params string[] roles)
    {
        HttpClient c = CreateClient();
        c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", TestAuth.Token(user, roles, "fbmcp-c"));
        return c;
    }

    public HttpClient InternalClient()
    {
        HttpClient c = CreateClient();
        c.DefaultRequestHeaders.Add(AuthApiClient.SecretHeader, TestAuth.Secret);
        return c;
    }
}
