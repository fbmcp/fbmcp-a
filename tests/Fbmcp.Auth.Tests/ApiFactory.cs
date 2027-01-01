// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Fbmcp.Auth;
using Fbmcp.Auth.Identity;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Fbmcp.Auth.Tests;

/// <summary>Tokens signed with a test key, in the shape Keycloak sends them.</summary>
public static class TestAuth
{
    public const string Issuer = "https://keycloak.test/realms/fbmcp";
    public const string RolesClient = "fbmcp-a";

    public static readonly SymmetricSecurityKey Key = new(Encoding.UTF8.GetBytes("fbmcp-a-integration-tests-signing-key-0123456789"));

    public static string Token(
        string user,
        string[] roles,
        string audience,
        string? rolesClient = RolesClient,
        string? clientId = null,
        string[]? workspaces = null,
        DateTimeOffset? signedInAt = null)
    {
        var claims = new Dictionary<string, object>
        {
            ["resource_access"] = JsonSerializer.SerializeToElement(new Dictionary<string, object>
            {
                [rolesClient ?? RolesClient] = new { roles },
            }),
        };
        if (signedInAt is { } at)
        {
            claims[AuthClaims.SignedInAt] = at.ToUnixTimeSeconds();
        }
        if (workspaces is { Length: > 0 })
        {
            claims[AuthClaims.WorkspacesClaim] = JsonSerializer.SerializeToElement(workspaces);
        }
        List<Claim> idClaims = [new Claim("sub", "user-" + user)];
        if (!string.IsNullOrEmpty(user) && clientId is null)
        {
            idClaims.Add(new Claim("preferred_username", user));
        }
        if (!string.IsNullOrEmpty(clientId))
        {
            idClaims.Add(new Claim("client_id", clientId));
        }
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = audience,
            Expires = DateTime.UtcNow.AddHours(1),
            SigningCredentials = new SigningCredentials(Key, SecurityAlgorithms.HmacSha256),
            Subject = new ClaimsIdentity(idClaims),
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
        return KeycloakTokenValidator.FromJwt(jwt, TestAuth.RolesClient);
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
        ["user-erin"] = "erin",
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

    public Task<string?> VerifiedEmailAsync(string userId, CancellationToken ct) => Task.FromResult(userId == "user-bob" ? "bob@mail.test" : null);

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

    public Task<bool> EndSessionAsync(string userId, string sessionId, CancellationToken ct) =>
        Task.FromResult((userId, sessionId) == ("user-alice", "session-1"));

    public Task<IReadOnlyList<ServiceAccountDto>> ListServiceAccountsAsync(CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<ServiceAccountDto>>(
        [
            new ServiceAccountDto("fbmcp-headless", "Headless monitoring client", true, "sa-headless", [AuthRoles.Operator]),
        ]);
}

/// <summary>What Keycloak says about tokens: they count, unless a test says otherwise.</summary>
internal sealed class FakeState : ITokenState
{
    public ConcurrentDictionary<string, TokenState?> Changed { get; } = new(StringComparer.Ordinal);

    public Task<TokenState?> ReadAsync(string token, CancellationToken ct) =>
        Task.FromResult(Changed.TryGetValue(token, out TokenState? now) ? now : new TokenState(AuthRoles.All));
}

internal sealed class FakeKeycloakAccounts : IKeycloakAccounts
{
    public Task<AccountDto?> FindAsync(string email, CancellationToken ct) => Task.FromResult(email == "ann@mail.test" ? new AccountDto("ann", email, true, true, false, false) : null);
    public Task<AccountDto?> ReadAsync(string userId, CancellationToken ct) => FindAsync(userId + "@mail.test", ct);
    public Task<string> CreateAsync(string email, bool passkey, bool invited, CancellationToken ct) => Task.FromResult(passkey ? "with-passkey" : "with-app");
    public Task<bool> RemoveUnfinishedAsync(string userId, CancellationToken ct) => Task.FromResult(false);
    public Task<bool> CloseAsync(string userId, CancellationToken ct) => Task.FromResult(true);
    public Task<bool> RemoveClosedAsync(string userId, CancellationToken ct) => Task.FromResult(true);
    public Task<bool> ResetFactorAsync(string userId, CancellationToken ct) => Task.FromResult(true);
    public Task<IReadOnlyList<AccountEventDto>> EventsAsync(string userId, int skip, CancellationToken ct) => Task.FromResult<IReadOnlyList<AccountEventDto>>([]);
}

internal sealed class FakeExchanger : ITokenExchanger
{
    public Task<(string AccessToken, int ExpiresIn)> ExchangeAsync(string subjectToken, string audience, CancellationToken ct) =>
        Task.FromResult(($"exchanged-for-{audience}", 300));
}

/// <summary>fbmcp-a on its own: no Keycloak and no network.</summary>
public class ApiFactory : WebApplicationFactory<Program>
{
    internal FakeState State { get; } = new();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseSetting("Keycloak:Authority", TestAuth.Issuer);
        builder.ConfigureServices(s =>
        {
            s.RemoveAll<ITokenValidator>();
            s.AddSingleton<ITokenValidator, TestTokenValidator>();
            s.RemoveAll<IKeycloakAdmin>();
            s.AddSingleton<IKeycloakAdmin, FakeAdmin>();
            s.RemoveAll<ITokenExchanger>();
            s.AddSingleton<ITokenExchanger, FakeExchanger>();
            s.RemoveAll<IKeycloakAccounts>();
            s.AddSingleton<IKeycloakAccounts, FakeKeycloakAccounts>();
            s.AddSingleton(State);
            s.AddSingleton<ITokenState>(State);
            s.AddTestCaller(ServiceNames.Gateway);
        });
    }

    /// <summary>The gateway, with the token of a signed-in user who has these roles.</summary>
    public HttpClient PortalClient(params string[] roles) => ClientFor("alice", roles);

    public HttpClient ClientFor(string user, params string[] roles)
    {
        HttpClient c = CreateClient();
        c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", TestAuth.Token(user, roles, "fbmcp-a", signedInAt: DateTimeOffset.UtcNow));
        return c;
    }

    public HttpClient Service(string name)
    {
        HttpClient c = CreateClient();
        c.DefaultRequestHeaders.Add(TestCaller.Header, name);
        return c;
    }
}

/// <summary>fbmcp-a for an installation whose users are strangers to each other.</summary>
public sealed class SeparateUsersFactory : ApiFactory
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);
        builder.UseSetting("Access:SeparateUsers", "true");
    }
}
