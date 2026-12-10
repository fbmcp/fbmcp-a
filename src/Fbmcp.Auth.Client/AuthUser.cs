// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

namespace Fbmcp.Auth;

/// <summary>A user as fbmcp-a describes them: the Keycloak subject, the name they sign in with, and their roles.</summary>
public sealed record AuthUser(string UserId, string UserName, IReadOnlyList<string> Roles)
{
    public bool HasRole(string role) => Roles.Contains(role, StringComparer.Ordinal);
}

/// <summary>The role names of the fbmcp realm, as client roles of the <c>fbmcp-a</c> client.</summary>
public static class AuthRoles
{
    /// <summary>The Keycloak client whose roles every module reads.</summary>
    public const string Client = "fbmcp-a";

    public const string Viewer = "viewer";
    public const string Operator = "operator";
    public const string Admin = "admin";

    /// <summary>The three roles, weakest first. Each includes the ones before it.</summary>
    public static readonly IReadOnlyList<string> All = [Viewer, Operator, Admin];

    /// <summary>True when <paramref name="role"/> is one of the three.</summary>
    public static bool IsKnown(string? role) => role is Viewer or Operator or Admin;

    /// <summary>
    /// The roles a role implies: admin includes operator, operator includes viewer. Empty for an unknown role.
    /// </summary>
    public static IReadOnlyList<string> Implied(string? role) =>
        role switch
        {
            Viewer => [Viewer],
            Operator => [Viewer, Operator],
            Admin => All,
            _ => [],
        };

    /// <summary>The strongest of the roles a user holds, or null for none.</summary>
    public static string? Strongest(IEnumerable<string> roles)
    {
        int best = -1;
        foreach (string role in roles)
        {
            int index = IndexOf(role);
            if (index > best)
            {
                best = index;
            }
        }
        return best < 0 ? null : All[best];
    }

    /// <summary>The weakest role that implies every role in <paramref name="roles"/>, or null when one is unknown.</summary>
    public static string? Weakest(IEnumerable<string> roles)
    {
        string? result = null;
        foreach (string role in roles)
        {
            if (!IsKnown(role))
            {
                return null;
            }
            if (result is null || IndexOf(role) > IndexOf(result))
            {
                result = role;
            }
        }
        return result;
    }

    private static int IndexOf(string role) =>
        role switch
        {
            Viewer => 0,
            Operator => 1,
            Admin => 2,
            _ => -1,
        };
}

/// <summary>The claim types a checked token carries to the module's endpoints.</summary>
public static class AuthClaims
{
    public const string Subject = "sub";
    public const string UserName = "preferred_username";
    public const string Role = "role";
}

/// <summary>The authorization policies every module gets from <see cref="AuthServiceCollectionExtensions.AddFbmcpAuth"/>.</summary>
public static class AuthPolicies
{
    public const string Viewer = "viewer";
    public const string Operator = "operator";
    public const string Admin = "admin";
}
