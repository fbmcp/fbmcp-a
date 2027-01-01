// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

namespace Fbmcp.Auth.Database.Tests;

/// <summary>
/// The key service that fbmcp-docker's <c>scripts/test-key-service.sh start</c> runs: the real one, with the accounts and
/// rights of an installation. All tests share it, so a user has the same key in each of their databases.
/// </summary>
public static class TestKeys
{
    /// <summary>The settings of a service that encrypts.</summary>
    /// <param name="account">Whose place at the key service: <c>houses</c> or <c>messages</c>.</param>
    public static IReadOnlyDictionary<string, string?> Settings(string account) => new Dictionary<string, string?>
    {
        ["Keys:Url"] = Read("KEYS_URL"),
        ["Keys:Account"] = account,
        ["Service:Certificates"] = Path.Combine(Read("CERTIFICATES"), account switch
        {
            "houses" => "fbmcp-crud-real-estate",
            _ => "fbmcp-" + account,
        }),
    };

    private static string Read(string name) =>
        Environment.GetEnvironmentVariable($"FBMCP_TEST_{name}") is { Length: > 0 } value ? value
            : throw new InvalidOperationException($"FBMCP_TEST_{name} is not set. Start the key service for tests: eval \"$(fbmcp-docker/scripts/test-key-service.sh start)\"");
}
