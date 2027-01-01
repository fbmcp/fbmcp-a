// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Globalization;
using Fbmcp.Auth.Keys;

namespace Fbmcp.Accounts.Departures;

/// <summary>Somebody who left, and the day they did.</summary>
internal sealed record Left(string UserId, DateOnly Day);

/// <summary>
/// Who left lately, kept in the key service. A backup of a database can bring a deleted person back. This list is in none of
/// the databases, so it still knows whom to delete again.
/// </summary>
internal interface ILeftLately
{
    Task AddAsync(string userId, CancellationToken ct);

    /// <summary>Those whom a backup can still hold.</summary>
    Task<IReadOnlyList<Left>> ListAsync(CancellationToken ct);

    /// <summary>Destroys the keys of what was encrypted for a user, or for an owner who was several people. Nobody can read it any more, in no backup either.</summary>
    Task DestroyKeysAsync(string owner, CancellationToken ct);
}

/// <summary>The account of this service at the key service can destroy the keys of the houses and the messages, but not read them.</summary>
internal sealed class LeftLately(KeyStore keys, AccountsOptions options, TimeProvider time) : ILeftLately
{
    private const string Day = "yyyyMMdd";
    private static readonly string[] Places = ["houses", "messages"];

    public async Task AddAsync(string userId, CancellationToken ct) =>
        await keys.AddAsync(time.GetUtcNow().ToString(Day, CultureInfo.InvariantCulture) + "-" + userId, "left", ct).ConfigureAwait(false);

    public async Task<IReadOnlyList<Left>> ListAsync(CancellationToken ct)
    {
        DateOnly oldest = DateOnly.FromDateTime(time.GetUtcNow().UtcDateTime).AddDays(-options.BackupsGoneDays);
        var left = new List<Left>();
        foreach (string name in await keys.NamesAsync(ct).ConfigureAwait(false))
        {
            var one = new Left(name[(Day.Length + 1)..], DateOnly.ParseExact(name[..Day.Length], Day, CultureInfo.InvariantCulture));
            if (one.Day < oldest)
            {
                await keys.RemoveAsync(name, ct).ConfigureAwait(false);
            }
            else
            {
                left.Add(one);
            }
        }
        return left;
    }

    public async Task DestroyKeysAsync(string owner, CancellationToken ct)
    {
        foreach (string place in Places)
        {
            await keys.DestroyAsync(place, OwnerKeys.Name(owner), ct).ConfigureAwait(false);
        }
    }
}
