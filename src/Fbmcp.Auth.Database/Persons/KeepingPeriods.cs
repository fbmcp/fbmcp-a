// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Fbmcp.Auth.Database;

/// <summary>How long a service keeps something before it deletes it by itself.</summary>
/// <param name="What">A short name that the portal has words for, such as guests.</param>
public sealed record KeepingPeriod(string What, int Days);

public static class KeepingPeriodEndpoints
{
    /// <summary>The name of the call, for the list of who may make which.</summary>
    public const string Call = "listKeepingPeriods";

    /// <summary>Tells users how long what is kept, from the settings that the deletion itself uses, so that the two cannot differ.</summary>
    public static RouteHandlerBuilder MapKeepingPeriods(this IEndpointRouteBuilder api, Func<IServiceProvider, IReadOnlyList<KeepingPeriod>> periods)
    {
        ArgumentNullException.ThrowIfNull(periods);
        return api.MapGet("/keeping-periods", (HttpContext http) => TypedResults.Ok(periods(http.RequestServices))).WithName(Call).WithTags("Own data");
    }
}
