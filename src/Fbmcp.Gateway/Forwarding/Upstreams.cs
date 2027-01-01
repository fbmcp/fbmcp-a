// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth.Identity;
using Fbmcp.Gateway.Requests;

namespace Fbmcp.Gateway.Forwarding;

/// <summary>One service behind the gateway.</summary>
/// <param name="Path">The part of the gateway's address that means this service.</param>
/// <param name="Service">The name in its certificate.</param>
/// <param name="Audience">For whom the tokens are that it accepts; null: the sign-in's own token is for it.</param>
/// <param name="Below">Only paths of the service below this one can be reached.</param>
/// <param name="Setting">The setting with its address. A portal without the service leaves it empty.</param>
/// <param name="Changes">What its users write is counted, because it is not only questions.</param>
internal sealed record Upstream(string Path, string Service, string? Audience, string Below, string Setting, bool Changes)
{
    /// <summary>fbmcp-c takes tables and reports of this size.</summary>
    private const long LargeBody = 32 * 1024 * 1024;

    public static readonly Upstream[] All =
    [
        new("core", ServiceNames.Core, "fbmcp-c", "/api/v1/", "Services:Core", Changes: false),
        new("auth", ServiceNames.Auth, null, "/v1/", "Auth:ServiceUrl", Changes: true),
        new("accounts", ServiceNames.Accounts, null, "/v1/", "Services:Accounts", Changes: true),
        new("assist", ServiceNames.Assist, "fbmcp-assist", "/v1/", "Services:Assist", Changes: false),
        new("houses", ServiceNames.Houses, "fbmcp-crud", "/api/", "Services:Houses", Changes: true),
        new("incidents", ServiceNames.Incidents, "fbmcp-crud", "/api/", "Services:Incidents", Changes: true),
        new("messages", ServiceNames.Messages, "fbmcp-crud", "/api/", "Services:Messages", Changes: true),
    ];

    public long BodyBytes => Service == ServiceNames.Core ? LargeBody : BodyLimit.Usual;
}
