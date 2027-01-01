// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth.Identity;

namespace Fbmcp.Accounts;

/// <summary>The settings of this installation. A missing one stops the start.</summary>
/// <param name="Key">Encrypts what waits here, 32 bytes. Without it nobody reads the links in a copy of the database.</param>
/// <param name="Terms">Null: nobody new may sign up. Lost second factors and mails of the sign-in work all the same.</param>
internal sealed record AccountsOptions(byte[] Key, Uri Portal, string PortalName, Terms? Terms, int BackupDays)
{
    /// <summary>
    /// After so many days no backup holds what was deleted today. A backup is made in full once a week and the days after it
    /// need it, so the last one that still knows a person goes up to eight days after its time. The rest is for days on which
    /// no backup could be made.
    /// </summary>
    public int BackupsGoneDays => BackupDays + 14;

    public static AccountsOptions Read(IConfiguration config)
    {
        string key = config["Accounts:Key"] ?? "";
        return new AccountsOptions(
            key.Length == 64 && key.All(char.IsAsciiHexDigit) ? Convert.FromHexString(key) : throw new InvalidOperationException("Accounts:Key has to be 64 hexadecimal digits."),
            Address(config, "Accounts:PortalUrl"),
            config["Accounts:PortalName"] is { Length: > 0 } name ? name : "daph",
            config.GetValue("Accounts:SignUp", false)
                ? new Terms(Address(config, "Accounts:TermsUrl"), Address(config, "Accounts:PrivacyUrl"), Needed(config, "Accounts:TermsVersion"),
                    Address(config, "Accounts:AgreementUrl"), Address(config, "Accounts:SuppliersUrl"), Address(config, "Accounts:GuestNoticeUrl"))
                : null,
            config.GetValue("Accounts:BackupDays", 30) is var days and > 0 and <= 3650 ? days : throw new InvalidOperationException("Accounts:BackupDays has to be between 1 and 3650."));
    }

    /// <summary>The services that keep something about a user.</summary>
    public static readonly IReadOnlyList<string> Keepers = [ServiceNames.Gateway, ServiceNames.Core, ServiceNames.Houses, ServiceNames.Messages];

    internal static string Needed(IConfiguration config, string name) =>
        config[name] is { Length: > 0 } value ? value : throw new InvalidOperationException($"{name} is not set.");

    internal static Uri Address(IConfiguration config, string name) =>
        Uri.TryCreate(Needed(config, name), UriKind.Absolute, out Uri? uri) && uri.Scheme == Uri.UriSchemeHttps
            ? uri
            : throw new InvalidOperationException($"{name} has to be an https address.");
}

/// <summary>What a new user accepts. The version is kept with their sign-up.</summary>
/// <param name="Agreement">What the portal and an owner agree on about the data of guests.</param>
/// <param name="Suppliers">Who else gets data.</param>
/// <param name="GuestNotice">What owners can give to their guests.</param>
internal sealed record Terms(Uri Page, Uri Privacy, string Version, Uri Agreement, Uri Suppliers, Uri GuestNotice);
