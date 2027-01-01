// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Collections.Frozen;
using Fbmcp.Auth.Identity;

namespace Fbmcp.Auth;

/// <summary>What one service may ask fbmcp-a.</summary>
/// <param name="Audience">The tokens it receives are for this audience. It may ask about these alone.</param>
/// <param name="ExchangeFor">For which audiences it may exchange such a token.</param>
/// <param name="Names">Whether it may look up the names of users.</param>
/// <param name="Sessions">Whether it may end a user's session.</param>
/// <param name="Accounts">Whether it may make accounts and remove a lost second factor.</param>
/// <param name="Own">Whether it may ask for the email address of the user whose token it got, and make them an owner.</param>
internal sealed record CallerRights(string Audience, string[] ExchangeFor, bool Names = false, bool Sessions = false, bool Accounts = false, bool Own = false);

/// <summary>
/// The rights of every service, by the name in its certificate. With the certificate of one service nobody gets what
/// another one may have.
/// </summary>
internal static class Rights
{
    private static readonly CallerRights OwnRecords = new("fbmcp-crud", []);

    private static readonly FrozenDictionary<string, CallerRights> ByCaller = new Dictionary<string, CallerRights>(StringComparer.Ordinal)
    {
        // The tokens of the portal's sign-in are for fbmcp-a, so they open no other service.
        [ServiceNames.Gateway] = new("fbmcp-a", ["fbmcp-c", "fbmcp-crud", "fbmcp-assist"], Sessions: true),
        // The admins who start a recovery come through the gateway with the token of their sign-in.
        [ServiceNames.Accounts] = new("fbmcp-a", [], Accounts: true),
        [ServiceNames.Core] = new("fbmcp-c", [], Names: true),
        [ServiceNames.Assist] = new("fbmcp-assist", ["fbmcp-mcp", "fbmcp-c"]),
        [ServiceNames.Query] = new("fbmcp-mcp", ["fbmcp-c"]),
        [ServiceNames.HousesMcp] = new("fbmcp-mcp", ["fbmcp-crud"]),
        [ServiceNames.Admin] = new("fbmcp-admin", ["fbmcp-c", "fbmcp-assist"]),
        [ServiceNames.Houses] = OwnRecords with { Own = true },
        [ServiceNames.Messages] = OwnRecords,
        [ServiceNames.Incidents] = OwnRecords,
        ["fbmcp-crud-hotels"] = OwnRecords,
        ["fbmcp-crud-schools"] = OwnRecords,
    }.ToFrozenDictionary(StringComparer.Ordinal);

    public static string[] Callers => [.. ByCaller.Keys];

    /// <summary>The rights of whoever sent the request; null: none.</summary>
    public static CallerRights? Of(HttpContext http) =>
        http.ServiceCaller() is { } caller && ByCaller.TryGetValue(caller, out CallerRights? rights) ? rights : null;
}
