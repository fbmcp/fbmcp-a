// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Collections.Frozen;
using System.Security.Claims;
using Fbmcp.Auth;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;

namespace Fbmcp.Accounts.Recoveries;

/// <param name="Outcome">Null while it waits.</param>
internal sealed record RecoveryDto(Guid Id, string Email, string StartedBy, DateTimeOffset StartedAt, DateTimeOffset DueAt, DateTimeOffset? EndedAt, string? Outcome);

/// <param name="Email">Of the user who lost the second factor. The admin has checked who they are.</param>
internal sealed record StartRecovery(string? Email);

/// <param name="Waits">False: a new link was sent at once.</param>
internal sealed record RecoveryStarted(bool Waits);

/// <param name="Secret">What stands behind the # in the link of the warning.</param>
internal sealed record StopRecovery(string? Secret);

internal static class RecoveryEndpoints
{
    internal static readonly FrozenDictionary<string, string> Calls = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["listRecoveries"] = Permissions.UsersManage,
        ["startRecovery"] = Permissions.UsersManage,
        ["stopRecovery"] = Permissions.UsersManage,
    }.ToFrozenDictionary(StringComparer.Ordinal);

    public static void Map(WebApplication app)
    {
        app.MapPost(Paths.StopRecovery, StopByLinkAsync);
        RouteGroupBuilder admin = app.MapGroup("/v1/recoveries").RequirePermissions(Calls);
        admin.MapGet("", (Recoveries recoveries, CancellationToken ct) => recoveries.ListAsync(ct)).WithName("listRecoveries");
        admin.MapPost("", StartAsync).WithName("startRecovery");
        admin.MapDelete("/{id:guid}", StopAsync).WithName("stopRecovery");
    }

    private static async Task<Results<NoContent, NotFound>> StopByLinkAsync([FromBody] StopRecovery body, Recoveries recoveries, CancellationToken ct) =>
        await recoveries.StopAsync(body.Secret, ct).ConfigureAwait(false) ? TypedResults.NoContent() : TypedResults.NotFound();

    private static async Task<Results<Ok<RecoveryStarted>, ProblemHttpResult>> StartAsync(
        [FromBody] StartRecovery body, ClaimsPrincipal who, Recoveries recoveries, Bell<RecoveryWork> bell, CancellationToken ct)
    {
        Started started = EmailAddresses.Read(body.Email) is { } email ? await recoveries.StartAsync(email, who.User().UserName, ct).ConfigureAwait(false) : Started.NoSuchUser;
        bell.Ring();
        return started switch
        {
            Started.Yes or Started.NewLink => TypedResults.Ok(new RecoveryStarted(started == Started.Yes)),
            Started.IsAdmin => TypedResults.Problem("The second step of an admin can only be reset on the server.", statusCode: StatusCodes.Status409Conflict),
            Started.AlreadyRunning => TypedResults.Problem("This is already under way for this user.", statusCode: StatusCodes.Status409Conflict),
            _ => TypedResults.Problem("No user with this email address has finished signing up.", statusCode: StatusCodes.Status404NotFound),
        };
    }

    private static async Task<Results<NoContent, NotFound>> StopAsync(Guid id, ClaimsPrincipal who, Recoveries recoveries, CancellationToken ct) =>
        await recoveries.StopAsync(id, who.User().UserName, ct).ConfigureAwait(false) ? TypedResults.NoContent() : TypedResults.NotFound();
}
