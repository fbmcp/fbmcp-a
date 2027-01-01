// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

namespace Fbmcp.Gateway;

/// <summary>Where the gateway stands and whom it asks. A missing address stops the start.</summary>
internal sealed record GatewayOptions(Uri Portal, string Authority, Uri Metadata, Uri TokenEndpoint, string ClientId)
{
    /// <summary>The portal's origin, as a browser writes it.</summary>
    public string Origin { get; } = Portal.GetLeftPart(UriPartial.Authority);

    /// <summary>Where Keycloak sends the browser back to.</summary>
    public string Callback => Origin + Paths.Callback;

    public string AuthorizationEndpoint => Authority + "/protocol/openid-connect/auth";

    public static GatewayOptions Read(IConfiguration config)
    {
        Uri portal = Address(config, "Portal:Url");
        if (portal.Scheme != Uri.UriSchemeHttps || portal.PathAndQuery != "/")
        {
            throw new InvalidOperationException("Portal:Url has to be an https address without a path.");
        }
        string authority = Address(config, "Keycloak:Authority").AbsoluteUri.TrimEnd('/');
        return new GatewayOptions(
            portal,
            authority,
            Address(config, "Keycloak:MetadataAddress"),
            Address(config, "Keycloak:TokenEndpoint"),
            config["Keycloak:ClientId"] is { Length: > 0 } client ? client : throw new InvalidOperationException("Keycloak:ClientId is not set."));
    }

    private static Uri Address(IConfiguration config, string name) =>
        Uri.TryCreate(config[name], UriKind.Absolute, out Uri? uri) && uri.Scheme == Uri.UriSchemeHttps
            ? uri
            : throw new InvalidOperationException($"{name} is not set to an https address.");
}

/// <summary>The gateway's own paths.</summary>
internal static class Paths
{
    public const string Root = "/gateway";
    public const string Session = Root + "/session";
    public const string SignIn = Session + "/sign-in";
    public const string Callback = Session + "/callback";
    public const string SignUp = Root + "/sign-up";
    public const string StopRecovery = Root + "/recovery/stop";

    public const string StopDeparture = Root + "/deletion/stop";

    public const string MyData = Root + "/my-data";
}
