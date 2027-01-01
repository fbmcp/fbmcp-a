// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Accounts.Data;
using Fbmcp.Auth.Database;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;

namespace Fbmcp.Accounts.SignUps;

/// <summary>What the sign-up page needs. Not open: everything else is null.</summary>
internal sealed record SignUpPage(bool Open, Uri? Terms = null, Uri? Privacy = null, string? TermsVersion = null, Puzzle? Puzzle = null);

/// <param name="Factor">The second step the user wants: <c>app</c> or <c>passkey</c>.</param>
/// <param name="TermsVersion">The terms the user has accepted.</param>
/// <param name="Invited">They came from an invitation. Whoever says so gets less, so nobody has to prove it.</param>
internal sealed record SignUpForm(string? Email, string? Factor, string? TermsVersion, string? Puzzle, string? Answer, bool Invited = false);

/// <summary>The second steps a new user can choose from.</summary>
internal static class Factors
{
    public const string App = "app", Passkey = "passkey";
}

/// <summary>The sign-up form. Nothing in its answers says whether an email address has an account.</summary>
internal static class SignUpEndpoints
{
    public static void Map(WebApplication app)
    {
        app.MapGet(Paths.SignUp, PageAsync);
        app.MapPost(Paths.SignUp, SendAsync);
    }

    private static async Task<Ok<SignUpPage>> PageAsync(AccountsOptions options, Puzzles puzzles, CancellationToken ct) =>
        TypedResults.Ok(options.Terms is { } terms
            ? new SignUpPage(true, terms.Page, terms.Privacy, terms.Version, await puzzles.NewAsync(ct).ConfigureAwait(false))
            : new SignUpPage(false));

    private static async Task<Results<Accepted, NotFound, ProblemHttpResult>> SendAsync(
        [FromBody] SignUpForm form, AccountsOptions options, Puzzles puzzles, Secrets secrets, IServiceScopeFactory scopes, Bell<SignUpWork> bell, TimeProvider time, CancellationToken ct)
    {
        if (options.Terms is not { } terms)
        {
            return TypedResults.NotFound();
        }
        if (EmailAddresses.Read(form.Email) is not { } email)
        {
            return Problem("email", "This is not an email address.");
        }
        if (form.Factor is not (Factors.App or Factors.Passkey))
        {
            return Problem("factor", "Choose an authenticator app or a passkey.");
        }
        if (form.TermsVersion != terms.Version)
        {
            return Problem("terms", "The terms have changed. Load the page again and read them.");
        }
        if (!await puzzles.TakeAsync(form.Puzzle, form.Answer, ct).ConfigureAwait(false))
        {
            return Problem("puzzle", "The page was open for too long. Please send it again.");
        }
        // The answer is the same and takes the same time for everybody: what follows from the address happens afterwards.
        var id = Guid.NewGuid();
        DateTimeOffset now = time.GetUtcNow();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        AccountsDbContext db = scope.ServiceProvider.GetRequiredService<AccountsDbContext>();
        db.SignUpRequests.Add(new SignUpRequest
        {
            Id = id,
            Email = secrets.Seal(email, id),
            Factor = form.Factor,
            Invited = form.Invited,
            TermsVersion = terms.Version,
            AcceptedAt = now,
            NotBefore = now,
        });
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        bell.Ring();
        return TypedResults.Accepted((string?)null);
    }

    /// <param name="field">Names the part of the form, for the page.</param>
    private static ProblemHttpResult Problem(string field, string text) =>
        TypedResults.Problem(text, statusCode: StatusCodes.Status400BadRequest, extensions: new Dictionary<string, object?> { ["field"] = field });
}
