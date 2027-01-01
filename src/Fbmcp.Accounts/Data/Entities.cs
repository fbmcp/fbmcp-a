// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

namespace Fbmcp.Accounts.Data;

/// <summary>A form that somebody sent and nobody has worked on yet. The answer to the browser does not wait for it.</summary>
internal sealed class SignUpRequest
{
    public Guid Id { get; set; }

    /// <summary>The email address, encrypted.</summary>
    public byte[] Email { get; set; } = [];

    public string Factor { get; set; } = "";

    /// <summary>They came from an invitation, to help others.</summary>
    public bool Invited { get; set; }

    public string TermsVersion { get; set; } = "";
    public DateTimeOffset AcceptedAt { get; set; }
    public DateTimeOffset NotBefore { get; set; }
    public int Attempts { get; set; }
}

/// <summary>Who signed up here, and which terms they accepted when.</summary>
internal sealed class SignUp
{
    public Guid Id { get; set; }

    /// <summary>The user at Keycloak; null until there is one.</summary>
    public string? UserId { get; set; }

    /// <summary>Finds the row by the email address while the sign-up is not finished. Afterwards it is empty.</summary>
    public byte[]? EmailMark { get; set; }

    public string TermsVersion { get; set; } = "";
    public DateTimeOffset AcceptedAt { get; set; }

    /// <summary>When it was seen that the user has a password and a second factor.</summary>
    public DateTimeOffset? FinishedAt { get; set; }
}

/// <summary>An email that waits to be sent. The address and the text are encrypted, because the text may hold a link that opens an account.</summary>
internal sealed class Mail
{
    public Guid Id { get; set; }
    public byte[] Content { get; set; } = [];
    public DateTimeOffset NotBefore { get; set; }

    /// <summary>Afterwards it is of no use any more and is not sent.</summary>
    public DateTimeOffset EndsAt { get; set; }

    public int Attempts { get; set; }
}

/// <summary>That an email of one kind went to one address, so that nobody floods a mailbox through this service.</summary>
internal sealed class MailCount
{
    public Guid Id { get; set; }
    public byte[] Mark { get; set; } = [];
    public DateTimeOffset At { get; set; }
}

/// <summary>A puzzle that was solved. It counts once.</summary>
internal sealed class UsedPuzzle
{
    public Guid Id { get; set; }
    public DateTimeOffset EndsAt { get; set; }
}

/// <summary>Someone lost their second factor and their recovery codes, and an admin has checked who they are.</summary>
internal sealed class Recovery
{
    public Guid Id { get; set; }
    public string UserId { get; set; } = "";

    /// <summary>The email address, encrypted.</summary>
    public byte[] Email { get; set; } = [];

    public string StartedBy { get; set; } = "";
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset DueAt { get; set; }

    /// <summary>SHA-256 of what the link in the warning holds.</summary>
    public byte[] CancelHash { get; set; } = [];

    /// <summary>When it ended: the second factor was removed, or somebody stopped it.</summary>
    public DateTimeOffset? EndedAt { get; set; }

    /// <summary>Null while it waits.</summary>
    public string? Outcome { get; set; }
}

internal static class RecoveryOutcomes
{
    public const string Done = "done", CancelledByUser = "cancelled-by-user", CancelledByAdmin = "cancelled-by-admin", NotForThisUser = "not-for-this-user";
}

/// <summary>An account that is being deleted, with everything about its user.</summary>
internal sealed class Departure
{
    public Guid Id { get; set; }

    public string UserId { get; set; } = "";

    /// <summary>The email address, encrypted. Empty once the last email is sent and the provider forgot the address too.</summary>
    public byte[]? Email { get; set; }

    /// <summary>The admin who was asked to do it; null: the user.</summary>
    public string? StartedBy { get; set; }

    public DateTimeOffset StartedAt { get; set; }

    /// <summary>Until then it can be stopped.</summary>
    public DateTimeOffset DueAt { get; set; }

    /// <summary>SHA-256 of what the link in the warning holds.</summary>
    public byte[] CancelHash { get; set; } = [];

    public DepartureStep Step { get; set; }

    /// <summary>When to go on with it.</summary>
    public DateTimeOffset NotBefore { get; set; }

    public int Attempts { get; set; }

    public DateTimeOffset? EndedAt { get; set; }

    /// <summary>Null while it is under way.</summary>
    public string? Outcome { get; set; }

    public List<DeparturePart> Parts { get; } = [];
}

/// <summary>What comes next. The order is the order of the work.</summary>
internal enum DepartureStep
{
    /// <summary>Nothing has happened yet, and it can be stopped.</summary>
    Waiting,

    /// <summary>Nobody may sign in any more.</summary>
    Closing,

    /// <summary>The houses are taken off the platforms, and the services remove their records.</summary>
    Forgetting,

    /// <summary>The guests' messages. They come from the houses service, so they go after the houses.</summary>
    Messages,

    /// <summary>All once more, for what was still being written the first time.</summary>
    Again,

    /// <summary>The keys of what was encrypted, which makes it unreadable in backups too.</summary>
    Keys,

    Account,

    /// <summary>What the mail provider kept about the emails.</summary>
    MailProvider,
}

/// <summary>What one service has to do in one step.</summary>
internal sealed class DeparturePart
{
    public Guid DepartureId { get; set; }

    public DepartureStep Step { get; set; }

    /// <summary>The name in the service's certificate.</summary>
    public string Service { get; set; } = "";

    public DateTimeOffset NotBefore { get; set; }

    public DateTimeOffset? DoneAt { get; set; }

    /// <summary>What the service said that it still waits for.</summary>
    public string? WaitsFor { get; set; }
}

internal static class DepartureOutcomes
{
    public const string Done = "done", StoppedByUser = "stopped-by-user", StoppedByAdmin = "stopped-by-admin", NotForThisUser = "not-for-this-user";
}

/// <summary>A link with which a user gets the copy of their data once.</summary>
internal sealed class DownloadLink
{
    /// <summary>SHA-256 of what the link holds.</summary>
    public byte[] SecretHash { get; set; } = [];

    public string UserId { get; set; } = "";

    public DateTimeOffset EndsAt { get; set; }
}

/// <summary>A user agreed to a later version of the terms than the one they signed up with.</summary>
internal sealed class Agreement
{
    public Guid Id { get; set; }

    public string UserId { get; set; } = "";

    public string TermsVersion { get; set; } = "";

    public DateTimeOffset AcceptedAt { get; set; }
}
