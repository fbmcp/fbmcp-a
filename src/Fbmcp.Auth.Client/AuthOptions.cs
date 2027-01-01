// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

namespace Fbmcp.Auth;

/// <summary>
/// Where fbmcp-a is, and which audience this module's tokens carry (<c>Auth</c> in appsettings.json). The module shows
/// fbmcp-a its certificate, which says what it may ask.
/// </summary>
public sealed class AuthOptions
{
    public const string Section = "Auth";

    /// <summary>fbmcp-a's base address, for example <c>https://fbmcp-a:5120</c>.</summary>
    public Uri? ServiceUrl { get; set; }

    /// <summary>The audience the tokens reaching this module carry, for example <c>fbmcp-c</c>.</summary>
    public string Audience { get; set; } = "";

    /// <summary>How long one call to fbmcp-a may take.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// The scheme that answers a refusal (401). The MCP servers set it to their own challenge scheme so a refusal
    /// carries the protected resource metadata (RFC 9728). Null: this module's own scheme.
    /// </summary>
    public string? ChallengeScheme { get; set; }
}
