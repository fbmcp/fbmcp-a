// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Buffers.Binary;
using System.Buffers.Text;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Fbmcp.Accounts.Data;
using Fbmcp.Auth.Database;
using Microsoft.EntityFrameworkCore;

namespace Fbmcp.Accounts.SignUps;

/// <param name="Text">What has to be hashed together with the answer: SHA-256 of text, a full stop, and the answer.</param>
/// <param name="Bits">With how many zero bits the hash has to begin.</param>
internal sealed record Puzzle(string Text, int Bits);

/// <summary>
/// A sum that a browser needs a second or two for. One person does not notice it. A program that wants thousands of accounts
/// pays for each, and the more sign-ups arrive in an hour, the more they all pay. No other company sees the visitors.
/// </summary>
internal sealed class Puzzles(IServiceScopeFactory scopes, Secrets secrets, TimeProvider time)
{
    public static readonly TimeSpan Lasts = TimeSpan.FromHours(1);

    internal const int LeastBits = 17, MostBits = 22;

    /// <summary>So many sign-ups in an hour are nothing unusual.</summary>
    internal const int Usual = 50;

    private const int BodyLength = 16 + 8 + 1;

    public async Task<Puzzle> NewAsync(CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow();
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        int lately = await scope.ServiceProvider.GetRequiredService<AccountsDbContext>().UsedPuzzles.CountAsync(p => p.EndsAt > now, ct).ConfigureAwait(false);
        int bits = BitsFor(lately);
        byte[] text = new byte[BodyLength + 32];
        Guid.NewGuid().TryWriteBytes(text);
        BinaryPrimitives.WriteInt64BigEndian(text.AsSpan(16), (now + Lasts).ToUnixTimeSeconds());
        text[24] = (byte)bits;
        Sign(text.AsSpan(0, BodyLength)).CopyTo(text, BodyLength);
        return new Puzzle(Base64Url.EncodeToString(text), bits);
    }

    /// <summary>Whether the answer is right, and the first one to this puzzle.</summary>
    public async Task<bool> TakeAsync(string? puzzle, string? answer, CancellationToken ct)
    {
        byte[] text = new byte[BodyLength + 32];
        if (puzzle is not { Length: 76 } || answer is not { Length: > 0 and <= 20 } || !Base64Url.IsValid(puzzle)
            || !Base64Url.TryDecodeFromChars(puzzle, text, out int length) || length != text.Length
            || !CryptographicOperations.FixedTimeEquals(Sign(text.AsSpan(0, BodyLength)), text.AsSpan(BodyLength)))
        {
            return false;
        }
        var endsAt = DateTimeOffset.FromUnixTimeSeconds(BinaryPrimitives.ReadInt64BigEndian(text.AsSpan(16)));
        if (endsAt <= time.GetUtcNow() || ZeroBits(SHA256.HashData(Encoding.UTF8.GetBytes(puzzle + "." + answer))) < text[24])
        {
            return false;
        }
        var id = new Guid(text.AsSpan(0, 16));
        await using AsyncServiceScope scope = scopes.CreateWorkerScope();
        return await scope.ServiceProvider.GetRequiredService<AccountsDbContext>().Database
            .ExecuteSqlAsync($"INSERT INTO used_puzzles (id, ends_at) VALUES ({id}, {endsAt}) ON CONFLICT DO NOTHING", ct).ConfigureAwait(false) == 1;
    }

    /// <summary>Twice the work each time the number of sign-ups doubles.</summary>
    internal static int BitsFor(int signUpsInAnHour) =>
        Math.Min(MostBits, LeastBits + (signUpsInAnHour <= Usual ? 0 : (int)Math.Ceiling(Math.Log2((double)signUpsInAnHour / Usual))));

    internal static int ZeroBits(ReadOnlySpan<byte> hash) => BitOperations.LeadingZeroCount(BinaryPrimitives.ReadUInt64BigEndian(hash));

    private byte[] Sign(ReadOnlySpan<byte> body) => secrets.Mark("puzzle", Convert.ToHexString(body));
}
