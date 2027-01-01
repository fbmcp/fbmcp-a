// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Buffers.Text;
using Fbmcp.Auth;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;

namespace Fbmcp.Accounts.Mail;

/// <summary>An email that Keycloak wants to send.</summary>
internal sealed record MailRequest(string? To, string? Subject, string? Text, string? Html);

/// <param name="Token">The secret of the invitation: 32 bytes in base64url.</param>
internal sealed record InvitationMail(string? Email, string? Role, string? Token, DateTimeOffset ExpiresAt);

/// <summary>How many cleanings of someone are new, and so on.</summary>
internal sealed record CleaningNews(int Added, int Moved, int Cancelled, int Urgent, int Tomorrow, int TomorrowUrgent);

internal sealed record CleaningMail(string? UserId, CleaningNews? News);

internal static class MailEndpoints
{
    public static void Map(WebApplication app)
    {
        app.MapPost(Paths.Mail, AddAsync);
        app.MapPost(Paths.Invitation, InviteAsync);
        app.MapPost(Paths.Cleanings, CleaningsAsync);
    }

    private static async Task<Results<Accepted, ProblemHttpResult>> InviteAsync([FromBody] InvitationMail body, MailQueue queue, MailTexts texts, CancellationToken ct)
    {
        if (EmailAddresses.Read(body.Email) is not { } to || body.Role is not ("coordinator" or "cleaner" or "co-owner") || body.Token is not { Length: 43 } token || !Base64Url.IsValid(token))
        {
            return TypedResults.Problem("email, role and token are required.", statusCode: StatusCodes.Status400BadRequest);
        }
        return Answer(await queue.AddAsync(MailKind.Invitation, texts.Invitation(to, body.Role, token, body.ExpiresAt), ct).ConfigureAwait(false));
    }

    private static async Task<Results<Accepted, NotFound, ProblemHttpResult>> CleaningsAsync(
        [FromBody] CleaningMail body, IAccounts accounts, MailQueue queue, MailTexts texts, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(body.UserId) || body.News is not { } news || new[] { news.Added, news.Moved, news.Cancelled, news.Urgent, news.Tomorrow, news.TomorrowUrgent } is var n && (n.Any(x => x < 0) || n.All(x => x == 0)))
        {
            return TypedResults.Problem("userId and news are required.", statusCode: StatusCodes.Status400BadRequest);
        }
        try
        {
            if (await accounts.ReadAsync(body.UserId, ct).ConfigureAwait(false) is not { } account || EmailAddresses.Read(account.Email) is not { } to)
            {
                return TypedResults.NotFound();
            }
            return await queue.AddAsync(MailKind.Cleanings, texts.Cleanings(to, news), ct).ConfigureAwait(false) ? TypedResults.Accepted((string?)null) : TooMany();
        }
        catch (AuthServiceException e)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static Results<Accepted, ProblemHttpResult> Answer(bool taken) => taken ? TypedResults.Accepted((string?)null) : TooMany();

    private static ProblemHttpResult TooMany() => TypedResults.Problem("This address got too many emails lately.", statusCode: StatusCodes.Status429TooManyRequests);

    private static async Task<Results<Accepted, ProblemHttpResult>> AddAsync([FromBody] MailRequest body, MailQueue queue, CancellationToken ct)
    {
        if (EmailAddresses.Read(body.To) is not { } to || string.IsNullOrWhiteSpace(body.Subject) || string.IsNullOrWhiteSpace(body.Text))
        {
            return TypedResults.Problem("to, subject and text are required.", statusCode: StatusCodes.Status400BadRequest);
        }
        // Keycloak hears the same when there were too many: it would tell the user, and with that everybody who types the address.
        await queue.AddAsync(MailKind.SignIn, new Letter(to, body.Subject, body.Text, body.Html), ct).ConfigureAwait(false);
        return TypedResults.Accepted((string?)null);
    }
}
