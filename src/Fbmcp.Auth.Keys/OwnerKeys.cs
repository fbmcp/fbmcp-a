// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Caching.Memory;

namespace Fbmcp.Auth.Keys;

/// <summary>
/// The owners' keys, kept in memory for a while after their last use. A key that is known goes on working while the key
/// service is away.
/// </summary>
public sealed class OwnerKeys(KeyStore store, TimeProvider time) : IDisposable
{
    /// <summary>How long a key stays without a new look at the key service, and how long at most when that does not answer.</summary>
    private static readonly TimeSpan Fresh = TimeSpan.FromMinutes(15), Longest = TimeSpan.FromHours(12);

    private readonly MemoryCache _known = new(new MemoryCacheOptions { SizeLimit = 20_000 });

    private sealed record Known(OwnerKey Key, DateTimeOffset ReadAt);

    /// <summary>The owner's key; null: they have none yet.</summary>
    public async ValueTask<OwnerKey?> FindAsync(string owner, CancellationToken ct = default)
    {
        Known? known = Recent(owner, out OwnerKey? fresh);
        if (fresh is not null)
        {
            return fresh;
        }
        try
        {
            return Keep(owner, await store.ReadAsync(Name(owner), ct).ConfigureAwait(false), known);
        }
        catch (KeysUnavailableException) when (known is not null)
        {
            return known.Key;
        }
    }

    /// <inheritdoc cref="FindAsync"/>
    public OwnerKey? Find(string owner)
    {
        Known? known = Recent(owner, out OwnerKey? fresh);
        if (fresh is not null)
        {
            return fresh;
        }
        try
        {
            return Keep(owner, store.Read(Name(owner)), known);
        }
        catch (KeysUnavailableException) when (known is not null)
        {
            return known.Key;
        }
    }

    /// <summary>Has the owner's key at hand for <see cref="Find"/>. It never fails: who needs the key asks again and gets the error.</summary>
    public async ValueTask PrepareAsync(string owner, CancellationToken ct = default)
    {
        // Someone without a key would otherwise be looked up at each step of a request.
        if (_known.TryGetValue((owner, "none"), out _))
        {
            return;
        }
        try
        {
            if (await FindAsync(owner, ct).ConfigureAwait(false) is null)
            {
                _known.Set((owner, "none"), true, new MemoryCacheEntryOptions { Size = 1, AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(30) });
            }
        }
        catch (KeysUnavailableException)
        {
        }
    }

    /// <summary>
    /// Makes the first key of an owner. The caller has to know that nothing of theirs was encrypted before: a second key
    /// would not open it. When two do this at once, both get the same key.
    /// </summary>
    public async Task<OwnerKey> MakeAsync(string owner, CancellationToken ct = default)
    {
        string made = OwnerKey.New();
        string kept = await store.AddAsync(Name(owner), made, ct).ConfigureAwait(false)
            ? made
            : await store.ReadAsync(Name(owner), ct).ConfigureAwait(false) ?? throw new KeysUnavailableException("The key service did not keep a new key.");
        return Keep(owner, kept, null)!;
    }

    private Known? Recent(string owner, out OwnerKey? fresh)
    {
        ArgumentException.ThrowIfNullOrEmpty(owner);
        Known? known = _known.Get<Known>(owner);
        fresh = known is not null && time.GetUtcNow() - known.ReadAt < Fresh ? known.Key : null;
        return known;
    }

    private OwnerKey? Keep(string owner, string? stored, Known? before)
    {
        if (stored is null)
        {
            _known.Remove(owner);
            return null;
        }
        OwnerKey key = OwnerKey.Of(stored);
        key.Confirmed = before is not null && before.Key.Confirmed && before.Key.Mark == key.Mark;
        _known.Set(owner, new Known(key, time.GetUtcNow()), new MemoryCacheEntryOptions { Size = 1, SlidingExpiration = TimeSpan.FromHours(1), AbsoluteExpirationRelativeToNow = Longest });
        return key;
    }

    /// <summary>A name for the key service that has one form and no meaning.</summary>
    public static string Name(string owner) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(owner)));

    public void Dispose() => _known.Dispose();
}
