// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net.Mail;

namespace Fbmcp.Accounts;

internal static class EmailAddresses
{
    /// <summary>The address as it is stored, in small letters; null when it cannot be one.</summary>
    public static string? Read(string? typed)
    {
        string text = (typed ?? "").Trim();
        return text.Length is > 5 and <= 254 && text.All(c => char.IsAscii(c) && !char.IsControl(c) && c is not (' ' or '"' or '<' or '>' or ',' or ';' or '\\'))
            && MailAddress.TryCreate(text, out MailAddress? address) && address.Address == text
            && address.User.Length <= 64 && address.Host.Contains('.', StringComparison.Ordinal) && Uri.CheckHostName(address.Host) == UriHostNameType.Dns
#pragma warning disable CA1308 // Keycloak keeps them in small letters.
            ? text.ToLowerInvariant()
#pragma warning restore CA1308
            : null;
    }
}
