// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Fbmcp.Gateway.Sessions;

/// <summary>The tokens of one sign-in.</summary>
internal sealed record SessionTokens(string Access, string Refresh, DateTimeOffset AccessEndsAt);

/// <summary>
/// What is in a cookie: 32 random bytes that the gateway keeps nowhere. Everything else is made from them, so a copy of the
/// database opens no session.
/// </summary>
internal sealed class SessionSecret
{
    private const int Size = 32, NonceSize = 12, TagSize = 16;

    private readonly byte[] _bytes;

    private SessionSecret(byte[] bytes) => _bytes = bytes;

    public byte[] Hash => SHA256.HashData(_bytes);

    /// <summary>The value of the cookie.</summary>
    public string Text => Base64Url.EncodeToString(_bytes);

    public static SessionSecret New() => new(RandomNumberGenerator.GetBytes(Size));

    public static bool TryRead(string? text, [NotNullWhen(true)] out SessionSecret? secret)
    {
        secret = null;
        byte[] bytes = new byte[Size];
        if (text is not { Length: 43 } || !Base64Url.TryDecodeFromChars(text, bytes, out int written) || written != Size)
        {
            return false;
        }
        secret = new SessionSecret(bytes);
        return true;
    }

    /// <summary>A value of its own for each use, which tells nothing about the secret or the other values.</summary>
    public string Derive(string use) => Base64Url.EncodeToString(Key(use));

    public byte[] Seal(SessionTokens tokens, Guid session)
    {
        byte[] plain = JsonSerializer.SerializeToUtf8Bytes(tokens);
        byte[] result = new byte[NonceSize + TagSize + plain.Length];
        Span<byte> nonce = result.AsSpan(0, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(Key("tokens"), TagSize);
        aes.Encrypt(nonce, plain, result.AsSpan(NonceSize + TagSize), result.AsSpan(NonceSize, TagSize), session.ToByteArray());
        return result;
    }

    public SessionTokens Open(byte[] stored, Guid session)
    {
        byte[] plain = new byte[stored.Length - NonceSize - TagSize];
        using var aes = new AesGcm(Key("tokens"), TagSize);
        aes.Decrypt(stored.AsSpan(0, NonceSize), stored.AsSpan(NonceSize + TagSize), stored.AsSpan(NonceSize, TagSize), plain, session.ToByteArray());
        return JsonSerializer.Deserialize<SessionTokens>(plain)!;
    }

    private byte[] Key(string use) => HKDF.DeriveKey(HashAlgorithmName.SHA256, _bytes, Size, info: Encoding.UTF8.GetBytes("fbmcp-gateway " + use));
}
