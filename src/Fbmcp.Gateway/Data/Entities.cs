// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

namespace Fbmcp.Gateway.Data;

/// <summary>
/// A user who is signed in with one browser. It holds nothing that opens the session: of the cookie there is only a hash,
/// and the tokens are encrypted with a key that is made from the cookie.
/// </summary>
internal sealed class Session
{
    public Guid Id { get; set; }

    /// <summary>SHA-256 of the cookie's secret.</summary>
    public byte[] SecretHash { get; set; } = [];

    public string UserId { get; set; } = "";

    /// <summary>Keycloak's id of the session.</summary>
    public string KeycloakSession { get; set; } = "";

    /// <summary>The key that every request of this session is signed with. The browser keeps the other half and cannot export it.</summary>
    public byte[] PublicKey { get; set; } = [];

    public byte[] Tokens { get; set; } = [];

    /// <summary>The browser and system, for the user's list of sessions.</summary>
    public string Browser { get; set; } = "";

    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }

    /// <summary>When Keycloak ends it, unless it is used before.</summary>
    public DateTimeOffset EndsAt { get; set; }
}

/// <summary>A sign-in that has begun. The browser that began it has the cookie.</summary>
internal sealed class SignInAttempt
{
    public byte[] SecretHash { get; set; } = [];
    public byte[] PublicKey { get; set; } = [];
    public string ReturnTo { get; set; } = "";
    public DateTimeOffset EndsAt { get; set; }
}

/// <summary>A number that a signed request has used. No other request of that session may have it.</summary>
internal sealed class UsedNumber
{
    public Guid SessionId { get; set; }
    public string Number { get; set; } = "";

    /// <summary>When a request with it would be refused for its age alone.</summary>
    public DateTimeOffset EndsAt { get; set; }
}
