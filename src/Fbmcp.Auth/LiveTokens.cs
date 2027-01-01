// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;

namespace Fbmcp.Auth;

/// <summary>What Keycloak says about a token at this moment.</summary>
internal sealed record TokenState(IReadOnlyList<string> Roles);

internal interface ITokenState
{
    /// <summary>Null when the token counts no more: its session ended, or its user is disabled or gone.</summary>
    Task<TokenState?> ReadAsync(string token, CancellationToken ct);
}

/// <summary>Keycloak's token introspection (RFC 7662), as fbmcp-a's own client.</summary>
internal sealed class KeycloakTokenState(HttpClient http, IOptions<KeycloakOptions> options) : ITokenState
{
    private readonly KeycloakOptions _options = options.Value;

    public async Task<TokenState?> ReadAsync(string token, CancellationToken ct)
    {
        using var form = new FormUrlEncodedContent([new("client_id", _options.ClientId), new("token", token)]);
        try
        {
            using HttpResponseMessage response = await http.PostAsync(_options.ResolvedIntrospectionEndpoint(), form, ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new AuthBackendException($"Keycloak did not say whether a token still counts ({(int)response.StatusCode}).");
            }
            Answer? answer = await response.Content.ReadFromJsonAsync<Answer>(ct).ConfigureAwait(false);
            return answer?.Active == true ? new TokenState(KeycloakRoles.Of(answer.Access?.GetRawText(), _options.RolesClient)) : null;
        }
        catch (Exception e) when (e is HttpRequestException or JsonException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            throw new AuthBackendException($"Keycloak did not say whether a token still counts ({e.Message}).");
        }
    }

    private sealed record Answer(
        [property: JsonPropertyName("active")] bool Active,
        [property: JsonPropertyName("resource_access")] JsonElement? Access);
}

/// <summary>
/// The check of a user's token: it is genuine and for the right audience, and Keycloak still lets it count. The roles are
/// those the user has now, so a removed role is gone from the next request on.
/// </summary>
internal sealed class LiveTokens(ITokenValidator validator, ITokenState state)
{
    public async Task<AuthUser?> CheckAsync(string? token, string audience, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(token) || await validator.ValidateAsync(token, audience, ct).ConfigureAwait(false) is not { } user)
        {
            return null;
        }
        return await state.ReadAsync(token, ct).ConfigureAwait(false) is { } now
            ? user with { Roles = [.. user.Roles.Where(now.Roles.Contains)] }
            : null;
    }
}
