// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Fbmcp.Auth;

/// <summary>Asks for permissions on a module's calls. Each permission is a policy of the same name.</summary>
public static class PermissionAuthorization
{
    /// <summary>The policy of a call that is on no list: it refuses everyone.</summary>
    public const string Refused = "refused";

    /// <summary>The policy of a call that every signed-in user may make, even one without a role.</summary>
    public const string SignedIn = "signed-in";

    /// <summary>Whether the users of this installation are strangers to each other.</summary>
    public static bool SeparateUsers(this IConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(config);
        return config.GetValue("Access:SeparateUsers", false);
    }

    /// <summary>Registers one policy for each permission, and the log of who was refused by which.</summary>
    public static AuthorizationBuilder AddPermissions(this AuthorizationBuilder builder, bool separateUsers)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Services.AddSingleton<IAuthorizationMiddlewareResultHandler, RefusalLog>();
        foreach (string permission in Permissions.All)
        {
            builder.AddPolicy(permission, p =>
            {
                p.RequireAuthenticatedUser().RequireAssertion(c => c.User.May(permission, separateUsers));
                if (Permissions.NeedsRecentSignIn(permission))
                {
                    p.AddRequirements(new RecentSignIn());
                }
            });
        }
        return builder
            .AddPolicy(SignedIn, p => p.RequireAuthenticatedUser())
            .AddPolicy(Refused, p => p.RequireAuthenticatedUser().RequireAssertion(_ => false));
    }

    /// <summary>Whether the user has <paramref name="permission"/>.</summary>
    public static bool May(this ClaimsPrincipal user, string permission, bool separateUsers)
    {
        ArgumentNullException.ThrowIfNull(user);
        return Permissions.Of(user.FindAll(AuthClaims.Role).Select(c => c.Value), separateUsers).Contains(permission);
    }

    /// <summary>
    /// Asks for a permission on every call of the group, by its operation id. A call without an id, or whose id is not in
    /// <paramref name="byOperation"/>, is refused to everyone. A call may not opt out: one that allows anonymous callers
    /// stops the start.
    /// </summary>
    public static RouteGroupBuilder RequirePermissions(this RouteGroupBuilder group, IReadOnlyDictionary<string, string> byOperation)
    {
        ArgumentNullException.ThrowIfNull(group);
        ArgumentNullException.ThrowIfNull(byOperation);
        ((IEndpointConventionBuilder)group).Finally(b =>
        {
            string? id = b.Metadata.OfType<IEndpointNameMetadata>().LastOrDefault()?.EndpointName;
            if (b.Metadata.OfType<IAllowAnonymous>().Any())
            {
                throw new InvalidOperationException($"The call '{id ?? b.DisplayName}' allows anonymous callers inside a group that asks for permissions.");
            }
            b.Metadata.Add(new AuthorizeAttribute(id is not null && byOperation.TryGetValue(id, out string? policy) ? policy : Refused));
        });
        return group;
    }
}
