// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

namespace Fbmcp.Auth.Identity;

/// <summary>The names in the services' certificates.</summary>
public static class ServiceNames
{
    /// <summary>The reverse proxy. What it passes on comes from outside.</summary>
    public const string Proxy = "proxy";

    /// <summary>The portal's gateway. It passes on what signed-in users of the portal ask for.</summary>
    public const string Gateway = "fbmcp-gateway";

    public const string Auth = "fbmcp-a";

    /// <summary>Sign-up, lost second factors and the emails of the sign-in.</summary>
    public const string Accounts = "fbmcp-accounts";

    public const string Core = "fbmcp-c";
    public const string Assist = "fbmcp-assist";
    public const string Query = "fbmcp-query";
    public const string Admin = "fbmcp-admin";
    public const string HousesMcp = "fbmcp-houses-mcp";
    public const string Houses = "fbmcp-crud-real-estate";
    public const string Incidents = "fbmcp-crud-monitoring";
    public const string Messages = "fbmcp-messages";
    public const string Ml = "fbmcp-ml";
    public const string Keycloak = "keycloak";
    public const string Keys = "keys";
}
