// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Text.Json;

namespace Fbmcp.Auth;

/// <summary>Keycloak settings: the realm fbmcp-a signs in to and its own confidential client.</summary>
internal sealed class KeycloakOptions
{
    public const string Section = "Keycloak";

    /// <summary>The realm URL as it appears in tokens (<c>iss</c>), for example https://keycloak.example/realms/fbmcp.</summary>
    public string Authority { get; set; } = "";

    /// <summary>Where to read the realm's OIDC metadata when it differs from <see cref="Authority"/> (inside Docker).</summary>
    public string? MetadataAddress { get; set; }

    /// <summary>Where Keycloak's admin API is, when it differs from <see cref="Authority"/> (inside Docker).</summary>
    public string? AdminUrl { get; set; }

    /// <summary>The realm name, used for the admin API when <see cref="AdminUrl"/> is empty.</summary>
    public string Realm { get; set; } = "fbmcp";

    /// <summary>fbmcp-a's own client: it exchanges tokens and reads users and roles with it. Its certificate signs it in.</summary>
    public string ClientId { get; set; } = "fbmcp-a";

    /// <summary>The client whose roles are the fbmcp roles.</summary>
    public string RolesClient { get; set; } = AuthRoles.Client;

    /// <summary>The client with which the portal signs users in.</summary>
    public string PortalClient { get; set; } = "fbmcp-gateway";

    /// <summary>The token endpoint, for exchange and the admin service account. Empty: from <see cref="Authority"/>.</summary>
    public string? TokenEndpoint { get; set; }

    public Uri ResolvedTokenEndpoint() =>
        new(string.IsNullOrEmpty(TokenEndpoint) ? Authority.TrimEnd('/') + "/protocol/openid-connect/token" : TokenEndpoint);

    /// <summary>Where Keycloak says whether a token still counts. It is next to the token endpoint.</summary>
    public Uri ResolvedIntrospectionEndpoint() => new(ResolvedTokenEndpoint().AbsoluteUri + "/introspect");

    public Uri ResolvedMetadataAddress() =>
        new(string.IsNullOrEmpty(MetadataAddress)
            ? Authority.TrimEnd('/') + "/.well-known/openid-configuration"
            : MetadataAddress);

    /// <summary>Keycloak's admin API base URL for the realm. It ends in a slash, or a path added to it would replace the realm.</summary>
    public Uri ResolvedAdminUrl()
    {
        if (!string.IsNullOrEmpty(AdminUrl))
        {
            return new Uri(AdminUrl.TrimEnd('/') + "/");
        }
        // https://keycloak/realms/fbmcp -> https://keycloak/admin/realms/fbmcp
        string realmPath = "/realms/" + Realm;
        string authority = Authority.TrimEnd('/');
        int at = authority.LastIndexOf(realmPath, StringComparison.Ordinal);
        string root = at >= 0 ? authority[..at] : authority;
        return new Uri(root + "/admin/realms/" + Realm + "/");
    }
}

/// <summary>The roles in <c>resource_access.&lt;client&gt;.roles</c> of a Keycloak access token.</summary>
internal static class KeycloakRoles
{
    /// <summary>The fbmcp roles of a token: the roles of <paramref name="client"/>.</summary>
    public static IReadOnlyList<string> Of(string? resourceAccess, string client)
    {
        HashSet<string> found = new(StringComparer.Ordinal);
        Collect(resourceAccess, client, found);
        return [.. AuthRoles.All.Where(found.Contains)];
    }

    private static void Collect(string? resourceAccess, string client, HashSet<string> found)
    {
        if (string.IsNullOrEmpty(resourceAccess))
        {
            return;
        }
        try
        {
            using JsonDocument doc = JsonDocument.Parse(resourceAccess);
            if (doc.RootElement.TryGetProperty(client, out JsonElement c)
                && c.TryGetProperty("roles", out JsonElement roles) && roles.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement role in roles.EnumerateArray())
                {
                    if (role.ValueKind == JsonValueKind.String && AuthRoles.IsKnown(role.GetString()))
                    {
                        found.Add(role.GetString()!);
                    }
                }
            }
        }
        catch (JsonException)
        {
            // Not the shape Keycloak sends: no roles.
        }
    }
}
