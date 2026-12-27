// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Claims;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;

namespace Fbmcp.Auth;

/// <summary>The signed-in user or service account: who they are, their roles, and optional workspace scope.</summary>
public sealed record MeDto(string UserId, string UserName, IReadOnlyList<string> Roles, IReadOnlyList<string>? Workspaces = null);

/// <summary>A user for the portal's share dialog.</summary>
public sealed record UserDto(string UserId, string Name);

/// <summary>A Keycloak client with service-account (client_credentials) access enabled.</summary>
public sealed record ServiceAccountDto(string ClientId, string? Name, bool Enabled, string? UserId, IReadOnlyList<string> Roles);

/// <summary>The fbmcp roles to give a user; replaces the ones they have.</summary>
public sealed record SetRolesRequest(IReadOnlyList<string>? Roles);

/// <summary>A token a module wants checked, and the audience it must be for.</summary>
public sealed record IntrospectRequest(string? Token, string? Audience);

/// <summary>The answer to a token check. <c>active</c> false: the token is not good for that audience.</summary>
public sealed record IntrospectResponse(bool Active, string? UserId, string? UserName, IReadOnlyList<string>? Roles, IReadOnlyList<string>? Workspaces = null)
{
    public static readonly IntrospectResponse Inactive = new(false, null, null, null, null);
}

/// <summary>A token to exchange, for which audience.</summary>
public sealed record ExchangeRequest(string? SubjectToken, string? Audience);

/// <summary>The exchanged token and the lifetime Keycloak gave it, in seconds.</summary>
public sealed record ExchangeResponse(string AccessToken, int ExpiresIn);

/// <summary>The user ids modules know and need names for.</summary>
public sealed record UsersRequest(IReadOnlyList<string>? Ids);

/// <summary>The users among the ids that exist, by id and name.</summary>
public sealed record UsersResponse(IReadOnlyList<UserDto> Users);

/// <summary>fbmcp-a's API (docs/architecture.md).</summary>
internal static class Endpoints
{
    public static void Map(WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        RouteGroupBuilder v1 = app.MapGroup("/v1").RequireCors("portal").RequireAuthorization().WithTags("Auth");
        v1.MapGet("/me", Me).WithName("getMe").WithSummary("The signed-in user and their roles.");
        RouteHandlerBuilder users = v1.MapGet("/users", Users).WithName("listUsers").WithSummary("Users whose name contains q, at most max (20 by default).");
        // Users who are strangers to each other must not find each other by name.
        if (app.Configuration.GetValue("Access:SeparateUsers", false))
        {
            users.RequireAuthorization(AuthPolicies.Operator);
        }
        v1.MapGet("/users/{userId}/roles", GetRoles).WithName("getUserRoles").RequireAuthorization(AuthPolicies.Admin)
            .WithSummary("The fbmcp roles of a user.");
        v1.MapPut("/users/{userId}/roles", SetRoles).WithName("setUserRoles").RequireAuthorization(AuthPolicies.Admin)
            .ProducesProblem(StatusCodes.Status404NotFound).ProducesValidationProblem()
            .WithSummary("Replaces a user's fbmcp roles: any of viewer, operator, admin.");
        v1.MapGet("/clients/service-accounts", ServiceAccounts).WithName("listServiceAccounts").RequireAuthorization(AuthPolicies.Admin)
            .ProducesProblem(StatusCodes.Status502BadGateway)
            .WithSummary("Keycloak clients with service accounts (client_credentials) enabled and their fbmcp roles.");

        RouteGroupBuilder internalApi = app.MapGroup("/internal/v1").AddEndpointFilter<InternalSecretFilter>().WithTags("Internal");
        internalApi.MapPost("/introspect", Introspect).WithName("introspectToken").ProducesProblem(StatusCodes.Status502BadGateway)
            .WithSummary("Checks a token and returns the user and roles it proves.");
        internalApi.MapPost("/exchange", Exchange).WithName("exchangeToken").ProducesProblem(StatusCodes.Status502BadGateway)
            .WithSummary("Exchanges a caller's token for one of the same user for another audience.");
        internalApi.MapPost("/users", UserNames).WithName("listUserNames").ProducesProblem(StatusCodes.Status502BadGateway)
            .WithSummary("The names of the given user ids that exist.");
    }

    private static Ok<MeDto> Me(ClaimsPrincipal p)
    {
        AuthUser user = p.User();
        return TypedResults.Ok(new MeDto(user.UserId, user.UserName, user.Roles, user.Workspaces));
    }

    private static async Task<Results<Ok<IReadOnlyList<ServiceAccountDto>>, ProblemHttpResult>> ServiceAccounts(
        IKeycloakAdmin admin, CancellationToken ct)
    {
        try
        {
            return TypedResults.Ok(await admin.ListServiceAccountsAsync(ct).ConfigureAwait(false));
        }
        catch (KeycloakAdminException e)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static async Task<Results<Ok<IReadOnlyList<UserDto>>, ProblemHttpResult>> Users(
        IKeycloakAdmin admin, CancellationToken ct, [FromQuery] string? q = null, [FromQuery] int max = 20)
    {
        try
        {
            IReadOnlyList<AuthUserName> users = await admin.SearchUsersAsync(q, max, ct).ConfigureAwait(false);
            return TypedResults.Ok<IReadOnlyList<UserDto>>([.. users.Select(u => new UserDto(u.UserId, u.UserName))]);
        }
        catch (KeycloakAdminException e)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static async Task<Results<Ok<IReadOnlyList<string>>, NotFound, ProblemHttpResult>> GetRoles(
        string userId, IKeycloakAdmin admin, CancellationToken ct)
    {
        try
        {
            return TypedResults.Ok(await admin.RolesAsync(userId, ct).ConfigureAwait(false));
        }
        catch (KeycloakAdminException e) when (e.Status == System.Net.HttpStatusCode.NotFound)
        {
            return TypedResults.NotFound();
        }
        catch (KeycloakAdminException e)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static async Task<Results<Ok<IReadOnlyList<string>>, NotFound, ValidationProblem, ProblemHttpResult>> SetRoles(
        string userId, [FromBody] SetRolesRequest body, IKeycloakAdmin admin, CancellationToken ct)
    {
        IReadOnlyList<string> roles = body.Roles ?? [];
        string? unknown = roles.FirstOrDefault(r => !AuthRoles.IsKnown(r));
        if (unknown is not null)
        {
            return TypedResults.ValidationProblem(new Dictionary<string, string[]>
            {
                ["roles"] = [$"'{unknown}' is not one of {string.Join(", ", AuthRoles.All)}"],
            });
        }
        try
        {
            await admin.SetRolesAsync(userId, roles.Distinct(StringComparer.Ordinal).ToList(), ct).ConfigureAwait(false);
            return TypedResults.Ok(await admin.RolesAsync(userId, ct).ConfigureAwait(false));
        }
        catch (KeycloakAdminException e) when (e.Status == System.Net.HttpStatusCode.NotFound)
        {
            return TypedResults.NotFound();
        }
        catch (KeycloakAdminException e) when (e.Status == System.Net.HttpStatusCode.BadRequest)
        {
            return TypedResults.ValidationProblem(new Dictionary<string, string[]> { ["roles"] = [e.Message] });
        }
        catch (KeycloakAdminException e)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static async Task<Results<Ok<IntrospectResponse>, ProblemHttpResult>> Introspect(
        [FromBody] IntrospectRequest body, ITokenValidator validator, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(body.Token) || string.IsNullOrEmpty(body.Audience))
        {
            return TypedResults.Ok(IntrospectResponse.Inactive);
        }
        try
        {
            AuthUser? user = await validator.ValidateAsync(body.Token, body.Audience!, ct).ConfigureAwait(false);
            return user is null
                ? TypedResults.Ok(IntrospectResponse.Inactive)
                : TypedResults.Ok(new IntrospectResponse(true, user.UserId, user.UserName, user.Roles, user.Workspaces));
        }
        catch (AuthBackendException e)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static async Task<Results<Ok<ExchangeResponse>, ProblemHttpResult>> Exchange(
        [FromBody] ExchangeRequest body, ITokenExchanger exchanger, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(body.SubjectToken) || string.IsNullOrEmpty(body.Audience))
        {
            return TypedResults.Problem("subjectToken and audience are required.", statusCode: StatusCodes.Status400BadRequest);
        }
        try
        {
            (string token, int expiresIn) = await exchanger.ExchangeAsync(body.SubjectToken!, body.Audience!, ct).ConfigureAwait(false);
            return TypedResults.Ok(new ExchangeResponse(token, expiresIn));
        }
        catch (AuthBackendException e)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static async Task<Results<Ok<UsersResponse>, ProblemHttpResult>> UserNames(
        [FromBody] UsersRequest body, IKeycloakAdmin admin, CancellationToken ct)
    {
        try
        {
            IReadOnlyList<AuthUserName> users = await admin.UserNamesAsync(body.Ids ?? [], ct).ConfigureAwait(false);
            return TypedResults.Ok(new UsersResponse([.. users.Select(u => new UserDto(u.UserId, u.UserName))]));
        }
        catch (KeycloakAdminException e)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }
}
