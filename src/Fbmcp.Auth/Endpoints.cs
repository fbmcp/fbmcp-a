// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Collections.Frozen;
using System.Security.Claims;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;

namespace Fbmcp.Auth;

/// <summary>
/// The signed-in user or service account: who they are, their roles, what those let them do, and optional workspace scope.
/// The portal shows what <c>permissions</c> names; each service checks the same permission again on every call.
/// </summary>
public sealed record MeDto(
    string UserId, string UserName, IReadOnlyList<string> Roles, IReadOnlyList<string> Permissions, IReadOnlyList<string>? Workspaces = null);

/// <summary>A user for the portal's share dialog.</summary>
public sealed record UserDto(string UserId, string Name);

/// <summary>A Keycloak client with service-account (client_credentials) access enabled.</summary>
public sealed record ServiceAccountDto(string ClientId, string? Name, bool Enabled, string? UserId, IReadOnlyList<string> Roles);

/// <summary>The fbmcp roles to give a user; replaces the ones they have.</summary>
public sealed record SetRolesRequest(IReadOnlyList<string>? Roles);

/// <summary>A token a module wants checked, and the audience it must be for.</summary>
public sealed record IntrospectRequest(string? Token, string? Audience);

/// <summary>The answer to a token check. <c>active</c> false: the token is not good for that audience.</summary>
public sealed record IntrospectResponse(
    bool Active, string? UserId, string? UserName, IReadOnlyList<string>? Roles, IReadOnlyList<string>? Workspaces = null,
    DateTimeOffset? ExpiresAt = null, string? Client = null, DateTimeOffset? SignedInAt = null)
{
    public static readonly IntrospectResponse Inactive = new(false, null, null, null, null);
}

/// <summary>A token to exchange, for which audience.</summary>
public sealed record ExchangeRequest(string? SubjectToken, string? Audience);

/// <summary>The exchanged token and the lifetime Keycloak gave it, in seconds.</summary>
public sealed record ExchangeResponse(string AccessToken, int ExpiresIn);

/// <summary>One of a user's sessions, to be ended.</summary>
public sealed record EndSessionRequest(string? UserId, string? SessionId);

/// <summary><c>found</c> false: the user has no such session.</summary>
public sealed record EndSessionResponse(bool Found);

/// <summary>The user ids modules know and need names for.</summary>
public sealed record UsersRequest(IReadOnlyList<string>? Ids);

/// <summary>The users among the ids that exist, by id and name.</summary>
public sealed record UsersResponse(IReadOnlyList<UserDto> Users);

/// <summary>The token of a user, for something about that user.</summary>
public sealed record OwnRequest(string? Token);

/// <summary><c>email</c> null: they have not proved that an address is theirs.</summary>
public sealed record OwnEmailResponse(string? Email);

/// <summary>The roles the user has now. Tokens that were made before do not know of a new one.</summary>
public sealed record OwnRolesResponse(IReadOnlyList<string> Roles);

/// <summary>fbmcp-a's API.</summary>
internal static class Endpoints
{
    /// <summary>What each call of <c>/v1</c> asks for. A call that is not listed is refused.</summary>
    internal static readonly FrozenDictionary<string, string> Calls = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        // Also for someone without a role: the portal has to tell them that they have no access.
        ["getMe"] = PermissionAuthorization.SignedIn,
        // Users who are strangers to each other must not find each other by name.
        ["listUsers"] = Permissions.UsersSearch,
        ["getUserRoles"] = Permissions.UsersManage,
        ["setUserRoles"] = Permissions.UsersManage,
        ["listServiceAccounts"] = Permissions.UsersManage,
    }.ToFrozenDictionary(StringComparer.Ordinal);

    public static void Map(WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        RouteGroupBuilder v1 = app.MapGroup("/v1").WithTags("Auth").RequirePermissions(Calls);
        v1.MapGet("/me", Me).WithName("getMe").WithSummary("The signed-in user and their roles.");
        v1.MapGet("/users", Users).WithName("listUsers").WithSummary("Users whose name contains q, at most max (20 by default).");
        v1.MapGet("/users/{userId}/roles", GetRoles).WithName("getUserRoles")
            .WithSummary("The fbmcp roles of a user.");
        v1.MapPut("/users/{userId}/roles", SetRoles).WithName("setUserRoles")
            .ProducesProblem(StatusCodes.Status404NotFound).ProducesValidationProblem()
            .WithSummary("Replaces a user's fbmcp roles: any of member, viewer, operator, admin.");
        v1.MapGet("/clients/service-accounts", ServiceAccounts).WithName("listServiceAccounts")
            .ProducesProblem(StatusCodes.Status502BadGateway)
            .WithSummary("Keycloak clients with service accounts (client_credentials) enabled and their fbmcp roles.");

        RouteGroupBuilder internalApi = app.MapGroup("/internal/v1").WithTags("Internal");
        internalApi.MapPost("/introspect", Introspect).WithName("introspectToken").ProducesProblem(StatusCodes.Status502BadGateway)
            .WithSummary("Checks a token and returns the user and roles it proves.");
        internalApi.MapPost("/exchange", Exchange).WithName("exchangeToken").ProducesProblem(StatusCodes.Status502BadGateway)
            .WithSummary("Exchanges a caller's token for one of the same user for another audience.");
        internalApi.MapPost("/users", UserNames).WithName("listUserNames").ProducesProblem(StatusCodes.Status502BadGateway)
            .WithSummary("The names of the given user ids that exist.");
        internalApi.MapPost("/sessions/end", EndSession).WithName("endSession").ProducesProblem(StatusCodes.Status502BadGateway)
            .WithSummary("Ends a user's session, so that every token made in it stops counting.");
        internalApi.MapPost("/own/email", OwnEmail).WithName("getOwnEmail").ProducesProblem(StatusCodes.Status502BadGateway)
            .WithSummary("The confirmed email address of the user whose token this is.");
        internalApi.MapPost("/own/become-owner", BecomeOwner).WithName("becomeOwner").ProducesProblem(StatusCodes.Status502BadGateway)
            .WithSummary("Makes a user who was only invited a viewer.");
    }

    /// <summary>The user of a token that was made for the service that asks; null: the service may not ask, or the token does not count.</summary>
    private static async Task<AuthUser?> OwnAsync(OwnRequest body, HttpContext http, LiveTokens tokens, CancellationToken ct) =>
        Rights.Of(http) is { Own: true } rights ? await tokens.CheckAsync(body.Token, rights.Audience, ct).ConfigureAwait(false) : null;

    private static async Task<Results<Ok<OwnEmailResponse>, ProblemHttpResult>> OwnEmail(
        [FromBody] OwnRequest body, HttpContext http, LiveTokens tokens, IKeycloakAdmin admin, CancellationToken ct)
    {
        try
        {
            return await OwnAsync(body, http, tokens, ct).ConfigureAwait(false) is { } user
                ? TypedResults.Ok(new OwnEmailResponse(await admin.VerifiedEmailAsync(user.UserId, ct).ConfigureAwait(false)))
                : NotForYou();
        }
        catch (Exception e) when (e is AuthBackendException or KeycloakAdminException)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static async Task<Results<Ok<OwnRolesResponse>, ProblemHttpResult>> BecomeOwner(
        [FromBody] OwnRequest body, HttpContext http, LiveTokens tokens, IKeycloakAdmin admin, CancellationToken ct)
    {
        try
        {
            if (await OwnAsync(body, http, tokens, ct).ConfigureAwait(false) is not { } user)
            {
                return NotForYou();
            }
            IReadOnlyList<string> roles = await admin.RolesAsync(user.UserId, ct).ConfigureAwait(false);
            // From here to there and no further. Someone without a role was shut out by an admin.
            if (AuthRoles.Strongest(roles) == AuthRoles.Member)
            {
                // The earlier role stays: the user's present token names only that one, and counts until it is renewed.
                roles = [AuthRoles.Member, AuthRoles.Viewer];
                await admin.SetRolesAsync(user.UserId, roles, ct).ConfigureAwait(false);
            }
            return TypedResults.Ok(new OwnRolesResponse(roles));
        }
        catch (Exception e) when (e is AuthBackendException or KeycloakAdminException)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static Ok<MeDto> Me(ClaimsPrincipal p, IConfiguration config)
    {
        AuthUser user = p.User();
        IReadOnlySet<string> permissions = Permissions.Of(user.Roles, config.SeparateUsers());
        return TypedResults.Ok(new MeDto(
            user.UserId, user.UserName, user.Roles, [.. Permissions.All.Where(permissions.Contains)], user.Workspaces));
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

    private static ProblemHttpResult NotForYou() =>
        TypedResults.Problem("This service may not ask that.", statusCode: StatusCodes.Status403Forbidden);

    private static async Task<Results<Ok<IntrospectResponse>, ProblemHttpResult>> Introspect(
        [FromBody] IntrospectRequest body, HttpContext http, LiveTokens tokens, CancellationToken ct)
    {
        if (Rights.Of(http)?.Audience is not { } audience || !string.Equals(audience, body.Audience, StringComparison.Ordinal))
        {
            return NotForYou();
        }
        try
        {
            AuthUser? user = await tokens.CheckAsync(body.Token, audience, ct).ConfigureAwait(false);
            return user is null
                ? TypedResults.Ok(IntrospectResponse.Inactive)
                : TypedResults.Ok(new IntrospectResponse(true, user.UserId, user.UserName, user.Roles, user.Workspaces, user.ExpiresAt, user.Client, user.SignedInAt));
        }
        catch (AuthBackendException e)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static async Task<Results<Ok<ExchangeResponse>, ProblemHttpResult>> Exchange(
        [FromBody] ExchangeRequest body, HttpContext http, ITokenValidator validator, ITokenExchanger exchanger, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(body.SubjectToken) || string.IsNullOrEmpty(body.Audience))
        {
            return TypedResults.Problem("subjectToken and audience are required.", statusCode: StatusCodes.Status400BadRequest);
        }
        try
        {
            if (Rights.Of(http) is not { } rights || !rights.ExchangeFor.Contains(body.Audience, StringComparer.Ordinal)
                || await validator.ValidateAsync(body.SubjectToken, rights.Audience, ct).ConfigureAwait(false) is null)
            {
                return NotForYou();
            }
            (string token, int expiresIn) = await exchanger.ExchangeAsync(body.SubjectToken!, body.Audience!, ct).ConfigureAwait(false);
            return TypedResults.Ok(new ExchangeResponse(token, expiresIn));
        }
        catch (AuthBackendException e)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static async Task<Results<Ok<UsersResponse>, ProblemHttpResult>> UserNames(
        [FromBody] UsersRequest body, HttpContext http, IKeycloakAdmin admin, CancellationToken ct)
    {
        if (Rights.Of(http)?.Names != true)
        {
            return NotForYou();
        }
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

    private static async Task<Results<Ok<EndSessionResponse>, ProblemHttpResult>> EndSession(
        [FromBody] EndSessionRequest body, HttpContext http, IKeycloakAdmin admin, CancellationToken ct)
    {
        if (Rights.Of(http)?.Sessions != true || string.IsNullOrEmpty(body.UserId) || string.IsNullOrEmpty(body.SessionId))
        {
            return NotForYou();
        }
        try
        {
            return TypedResults.Ok(new EndSessionResponse(await admin.EndSessionAsync(body.UserId, body.SessionId, ct).ConfigureAwait(false)));
        }
        catch (KeycloakAdminException e)
        {
            return TypedResults.Problem(e.Message, statusCode: StatusCodes.Status502BadGateway);
        }
    }
}
