// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Net;
using System.Text;

namespace Fbmcp.Accounts.Mail;

/// <summary>An email as a person gets it.</summary>
internal sealed record Letter(string To, string Subject, string Text, string? Html);

/// <summary>The emails this service writes itself. The ones with a link to set up an account come from Keycloak.</summary>
internal sealed class MailTexts(AccountsOptions options)
{
    /// <summary>For a sign-up with an address that has an account. The page tells nobody, so the owner of the address hears it here.</summary>
    public Letter AlreadyThere(string to) => Letter(to, $"You already have an account at {options.PortalName}",
        [
            $"Somebody entered this email address to sign up at {options.PortalName}. You already have an account, so nothing was changed.",
            "If it was you, sign in. On that page you can also set a new password if you forgot it.",
            "If it was not you, you do not have to do anything.",
        ], "Sign in", options.Portal);

    /// <summary>The warning before a second factor is removed.</summary>
    public Letter FactorWillBeRemoved(string to, DateTimeOffset at, Uri cancel) => Letter(to, $"Your second step at {options.PortalName} will be removed",
        [
            $"Our support was told that you lost your second step (authenticator app or passkey) and your recovery codes at {options.PortalName}.",
            $"On {at.UtcDateTime.ToString("d MMMM yyyy 'at' HH:mm", CultureInfo.InvariantCulture)} (UTC) the second step will be removed, and you will get a link to set up a new one.",
            "If you did not ask for this, someone may be trying to get into your account. Stop it now, and then change your password.",
        ], "Stop it", cancel);

    public Letter RecoveryWasStopped(string to) => Letter(to, $"Your second step at {options.PortalName} stays",
        ["The removal of your second step was stopped. Nothing was changed, and you sign in as before."], "Sign in", options.Portal);

    /// <summary>The link opens nothing without the user's own sign-in.</summary>
    public Letter Download(string to, TimeSpan lasts, string secret) => Letter(to, $"Your data at {options.PortalName}",
        [
            $"You asked for a copy of everything that {options.PortalName} keeps about you.",
            $"The link works once, for {lasts.TotalMinutes.ToString("0", CultureInfo.InvariantCulture)} minutes, and only while you are signed in.",
            "If you did not ask for this, somebody else may be signed in to your account. Open the settings of your account, end the sessions you do not know, and change your password.",
        ], "Get my data", new Uri(options.Portal, "/my-data#" + secret));

    /// <summary>The warning before everything is deleted.</summary>
    public Letter AccountWillBeDeleted(string to, bool asked, DateTimeOffset at, Uri stop) => Letter(to, $"Your account at {options.PortalName} will be deleted",
        [
            asked ? $"You asked to delete your account at {options.PortalName}." : $"Our support was asked to delete your account at {options.PortalName}.",
            $"On {at.UtcDateTime.ToString("d MMMM yyyy 'at' HH:mm", CultureInfo.InvariantCulture)} (UTC) your account is closed. Your houses are taken off the booking platforms, and everything about you, your houses and your guests is deleted. It cannot be brought back.",
            "Bookings that guests have made stay valid at the platforms. Before that day, get a copy of your data and look after the guests who are still to come.",
            "If you did not ask for this, stop it now, and then change your password.",
        ], "Stop it", stop);

    public Letter DepartureWasStopped(string to) => Letter(to, $"Your account at {options.PortalName} stays",
        ["The deletion of your account was stopped. Nothing was deleted, and you sign in as before."], "Sign in", options.Portal);

    public Letter AccountWasDeleted(string to) => Letter(to, $"Your account at {options.PortalName} was deleted",
        [
            $"Your account at {options.PortalName} and everything about you, your houses and your guests were deleted.",
            $"Our encrypted backups of them expire within {options.BackupsGoneDays} days. For security, the log of sign-ins is kept for 90 days.",
            "This is the last email to this address.",
        ], "Open the site", options.Portal);

    /// <summary>It names neither the owner nor a house: the address may be somebody else's.</summary>
    public Letter Invitation(string to, string role, string token, DateTimeOffset expiresAt) => Letter(to, $"You are invited to {options.PortalName}",
        [
            role switch
            {
                "cleaner" => $"An owner asks you to look after the cleaning of their houses. At {options.PortalName} you see where and when to clean.",
                "co-owner" => $"An owner wants to own houses together with you at {options.PortalName}. You then see and change everything about these houses, as they do: bookings, guests, money and messages.",
                _ => $"An owner asks you to coordinate their houses. At {options.PortalName} you see who stays when, and what there is to do.",
            },
            $"The link works once, until {expiresAt.UtcDateTime.ToString("d MMMM yyyy", CultureInfo.InvariantCulture)}. It works only with an account that has this email address. If you have none yet, you can make one there.",
            "If you do not expect this, you do not have to do anything.",
        ], "Open the invitation", new Uri(options.Portal, "/invitation#" + token));

    /// <summary>Only numbers: an email passes through many hands. What they are about is in the portal.</summary>
    public Letter Cleanings(string to, CleaningNews news)
    {
        static string Count(int n) => n == 1 ? "1 cleaning" : n.ToString(CultureInfo.InvariantCulture) + " cleanings";
        static string Are(int n) => n == 1 ? "is" : "are";
        var lines = new List<string>();
        if (news.Tomorrow > 0)
        {
            lines.Add($"You have {Count(news.Tomorrow)} tomorrow." + (news.TomorrowUrgent > 0 ? $" {(news.TomorrowUrgent == news.Tomorrow ? news.Tomorrow == 1 ? "It is" : "All are" : $"{news.TomorrowUrgent} of them {Are(news.TomorrowUrgent)}")} urgent: the next guest arrives on the same day." : ""));
        }
        if (news.Added > 0)
        {
            lines.Add($"{Count(news.Added)} {Are(news.Added)} new.");
        }
        if (news.Moved > 0)
        {
            lines.Add($"{Count(news.Moved)} moved to another day.");
        }
        if (news.Cancelled > 0)
        {
            lines.Add($"{Count(news.Cancelled)} {(news.Cancelled == 1 ? "was" : "were")} cancelled.");
        }
        if (news.Urgent > 0)
        {
            lines.Add($"{Count(news.Urgent)} became urgent: the next guest arrives on the same day.");
        }
        return Letter(to, news.Tomorrow > 0 ? $"Tomorrow: {Count(news.Tomorrow)}" : "Your cleanings changed", [.. lines], "See the cleanings", new Uri(options.Portal, "/assigned"));
    }

    private static Letter Letter(string to, string subject, string[] paragraphs, string button, Uri link)
    {
        string H(string s) => WebUtility.HtmlEncode(s);
        var html = new StringBuilder("<!DOCTYPE html><html lang=\"en\"><body style=\"font-family:system-ui,-apple-system,'Segoe UI',sans-serif;font-size:16px;line-height:1.5;color:#18181b;max-width:560px;margin:0 auto;padding:24px\">");
        foreach (string p in paragraphs)
        {
            html.Append(CultureInfo.InvariantCulture, $"<p>{H(p)}</p>");
        }
        html.Append(CultureInfo.InvariantCulture, $"<p><a href=\"{H(link.AbsoluteUri)}\" style=\"display:inline-block;padding:10px 18px;border-radius:8px;background:#18181b;color:#fafafa;text-decoration:none\">{H(button)}</a></p></body></html>");
        return new Letter(to, subject, string.Join("\n\n", paragraphs) + $"\n\n{button}: {link.AbsoluteUri}\n", html.ToString());
    }
}
