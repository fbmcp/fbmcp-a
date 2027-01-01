// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Collections.Frozen;
using System.Security.Claims;
using Fbmcp.Accounts.Recoveries;
using Fbmcp.Auth;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;

namespace Fbmcp.Accounts.Departures;

internal sealed record StartDeparture(string? Email);

/// <summary>Deleting the account of somebody who asked an admin for it, and stopping with the link in the warning.</summary>
internal static class DepartureEndpoints
{
    internal static readonly FrozenDictionary<string, string> Calls = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["listDepartures"] = Permissions.UsersManage,
        ["startDeparture"] = Permissions.UsersManage,
        ["stopDeparture"] = Permissions.UsersManage,
    }.ToFrozenDictionary(StringComparer.Ordinal);

    public static void Map(WebApplication app)
    {
        app.MapPost(Paths.StopDeparture, StopByLinkAsync);
        RouteGroupBuilder admin = app.MapGroup("/v1/departures").RequirePermissions(Calls);
        admin.MapGet("", (Departures departures, CancellationToken ct) => departures.ListAsync(ct)).WithName("listDepartures");
        admin.MapPost("", StartAsync).WithName("startDeparture");
        admin.MapDelete("/{id:guid}", StopAsync).WithName("stopDeparture");
    }

    private static async Task<Results<NoContent, NotFound>> StopByLinkAsync([FromBody] StopRecovery body, Departures departures, CancellationToken ct) =>
        await departures.StopAsync(body.Secret, ct).ConfigureAwait(false) ? TypedResults.NoContent() : TypedResults.NotFound();

    private static async Task<Results<NoContent, ProblemHttpResult>> StartAsync(
        [FromBody] StartDeparture body, ClaimsPrincipal who, IAccounts accounts, Departures departures, CancellationToken ct)
    {
        Account? account = EmailAddresses.Read(body.Email) is { } email ? await accounts.FindAsync(email, ct).ConfigureAwait(false) : null;
        return Refusal(await departures.StartAsync(account, who.User().UserName, ct).ConfigureAwait(false)) is { } no ? no : TypedResults.NoContent();
    }

    private static async Task<Results<NoContent, NotFound>> StopAsync(Guid id, ClaimsPrincipal who, Departures departures, CancellationToken ct) =>
        await departures.StopAsync(id, who.User().UserName, ct).ConfigureAwait(false) ? TypedResults.NoContent() : TypedResults.NotFound();

    internal static ProblemHttpResult? Refusal(Leaving leaving) => leaving switch
    {
        Leaving.Yes => null,
        Leaving.IsStaff => TypedResults.Problem("An account of staff is removed on the sign-in server, by another admin.", statusCode: StatusCodes.Status409Conflict),
        Leaving.AlreadyRunning => TypedResults.Problem("This account is already being deleted.", statusCode: StatusCodes.Status409Conflict),
        _ => TypedResults.Problem("No user with this email address has finished signing up.", statusCode: StatusCodes.Status404NotFound),
    };
}
