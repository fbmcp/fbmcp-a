// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;

namespace Fbmcp.Auth;

/// <summary>Whose account.</summary>
/// <param name="Skip">How many entries of the log are known already.</param>
internal sealed record AccountRequest(string? Email = null, string? UserId = null, string? Factor = null, bool Invited = false, int Skip = 0);

internal sealed record AccountCreated(string UserId);

/// <param name="Done">False: this account is not for that, and nothing was changed.</param>
internal sealed record AccountChanged(bool Done);

/// <summary>What fbmcp-accounts asks, and no other service.</summary>
internal static class AccountEndpoints
{
    public static void Map(WebApplication app)
    {
        RouteGroupBuilder accounts = app.MapGroup("/internal/v1/accounts").WithTags("Internal").AddEndpointFilter(OnlyAccountsAsync);
        accounts.MapPost("/find", FindAsync).WithName("findAccount");
        accounts.MapPost("/read", ReadAsync).WithName("readAccount");
        accounts.MapPost("/create", CreateAsync).WithName("createAccount");
        accounts.MapPost("/remove-unfinished", async Task<Ok<AccountChanged>> ([FromBody] AccountRequest body, IKeycloakAccounts keycloak, CancellationToken ct) =>
            TypedResults.Ok(new AccountChanged(await keycloak.RemoveUnfinishedAsync(body.UserId ?? "", ct).ConfigureAwait(false)))).WithName("removeUnfinishedAccount");
        accounts.MapPost("/close", async Task<Ok<AccountChanged>> ([FromBody] AccountRequest body, IKeycloakAccounts keycloak, CancellationToken ct) =>
            TypedResults.Ok(new AccountChanged(await keycloak.CloseAsync(body.UserId ?? "", ct).ConfigureAwait(false)))).WithName("closeAccount");
        accounts.MapPost("/remove-closed", async Task<Ok<AccountChanged>> ([FromBody] AccountRequest body, IKeycloakAccounts keycloak, CancellationToken ct) =>
            TypedResults.Ok(new AccountChanged(await keycloak.RemoveClosedAsync(body.UserId ?? "", ct).ConfigureAwait(false)))).WithName("removeClosedAccount");
        accounts.MapPost("/reset-factor", async Task<Ok<AccountChanged>> ([FromBody] AccountRequest body, IKeycloakAccounts keycloak, CancellationToken ct) =>
            TypedResults.Ok(new AccountChanged(await keycloak.ResetFactorAsync(body.UserId ?? "", ct).ConfigureAwait(false)))).WithName("resetFactor");
        accounts.MapPost("/events", async Task<Ok<IReadOnlyList<AccountEventDto>>> ([FromBody] AccountRequest body, IKeycloakAccounts keycloak, CancellationToken ct) =>
            TypedResults.Ok(await keycloak.EventsAsync(body.UserId ?? "", Math.Max(0, body.Skip), ct).ConfigureAwait(false))).WithName("listAccountEvents");
    }

    private static async ValueTask<object?> OnlyAccountsAsync(EndpointFilterInvocationContext call, EndpointFilterDelegate next)
    {
        AccountRequest body = call.GetArgument<AccountRequest>(0);
        if (Rights.Of(call.HttpContext)?.Accounts != true || string.IsNullOrEmpty(body.Email) == string.IsNullOrEmpty(body.UserId))
        {
            return TypedResults.Problem("This service may not ask that.", statusCode: StatusCodes.Status403Forbidden);
        }
        try
        {
            return await next(call).ConfigureAwait(false);
        }
        catch (KeycloakAdminException e)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static async Task<Results<Ok<AccountDto>, NoContent>> FindAsync([FromBody] AccountRequest body, IKeycloakAccounts keycloak, CancellationToken ct) =>
        await keycloak.FindAsync(body.Email ?? "", ct).ConfigureAwait(false) is { } account ? TypedResults.Ok(account) : TypedResults.NoContent();

    private static async Task<Results<Ok<AccountDto>, NoContent>> ReadAsync([FromBody] AccountRequest body, IKeycloakAccounts keycloak, CancellationToken ct) =>
        await keycloak.ReadAsync(body.UserId ?? "", ct).ConfigureAwait(false) is { } account ? TypedResults.Ok(account) : TypedResults.NoContent();

    private static async Task<Ok<AccountCreated>> CreateAsync([FromBody] AccountRequest body, IKeycloakAccounts keycloak, CancellationToken ct) =>
        TypedResults.Ok(new AccountCreated(await keycloak.CreateAsync(body.Email ?? "", body.Factor == "passkey", body.Invited, ct).ConfigureAwait(false)));
}
