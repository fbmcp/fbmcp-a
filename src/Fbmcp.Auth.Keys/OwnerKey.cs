// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;

namespace Fbmcp.Auth.Keys;

/// <summary>
/// One owner's key. From it come two more: one encrypts, the other makes fingerprints, so that knowing one says nothing
/// about the other.
/// </summary>
public sealed class OwnerKey
{
    /// <summary>How every encrypted text begins: what it is, and in which way it was made.</summary>
    public const string Prefix = "e1:";

    private const int Size = 32, NonceSize = 12, TagSize = 16;

    private readonly byte[] _fields, _fingerprints;

    private OwnerKey(byte[] key)
    {
        _fields = HKDF.Expand(HashAlgorithmName.SHA256, key, Size, "fbmcp fields 1"u8.ToArray());
        _fingerprints = HKDF.Expand(HashAlgorithmName.SHA256, key, Size, "fbmcp fingerprints 1"u8.ToArray());
        CryptographicOperations.ZeroMemory(key);
        Mark = Fingerprint("the key itself", "")[..22];
    }

    /// <summary>Says which key it is and nothing about it, so that a wrong one is noticed.</summary>
    public string Mark { get; }

    /// <summary>Whether <see cref="Mark"/> is known to be the one kept with the owner's data.</summary>
    public bool Confirmed { get; set; }

    public static string New() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(Size));

    public static OwnerKey Of(string stored)
    {
        byte[] key = Convert.FromBase64String(stored);
        return key.Length == Size ? new OwnerKey(key) : throw new CryptographicException("This is no owner's key.");
    }

    /// <param name="place">Where the text will be. It opens nowhere else.</param>
    public string Seal(string text, string place)
    {
        ArgumentNullException.ThrowIfNull(text);
        byte[] plain = Encoding.UTF8.GetBytes(text), sealed_ = new byte[NonceSize + plain.Length + TagSize];
        Span<byte> nonce = sealed_.AsSpan(0, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(_fields, TagSize);
        aes.Encrypt(nonce, plain, sealed_.AsSpan(NonceSize, plain.Length), sealed_.AsSpan(NonceSize + plain.Length), Encoding.UTF8.GetBytes(place));
        return Prefix + Convert.ToBase64String(sealed_);
    }

    /// <exception cref="CryptographicException">It was made with another key or for another place, or was changed.</exception>
    public string Open(string stored, string place)
    {
        ArgumentNullException.ThrowIfNull(stored);
        if (!stored.StartsWith(Prefix, StringComparison.Ordinal))
        {
            throw new CryptographicException($"What is stored at {place} is not encrypted.");
        }
        byte[] sealed_;
        try
        {
            sealed_ = Convert.FromBase64String(stored[Prefix.Length..]);
        }
        catch (FormatException e)
        {
            throw new CryptographicException($"What is stored at {place} was changed.", e);
        }
        if (sealed_.Length < NonceSize + TagSize)
        {
            throw new CryptographicException($"What is stored at {place} was changed.");
        }
        byte[] plain = new byte[sealed_.Length - NonceSize - TagSize];
        using var aes = new AesGcm(_fields, TagSize);
        aes.Decrypt(sealed_.AsSpan(0, NonceSize), sealed_.AsSpan(NonceSize, plain.Length), sealed_.AsSpan(NonceSize + plain.Length), plain, Encoding.UTF8.GetBytes(place));
        return Encoding.UTF8.GetString(plain);
    }

    /// <summary>The same for the same value of the same kind and owner, so a database can look for it without knowing the value.</summary>
    public string Fingerprint(string kind, string value) =>
        Convert.ToBase64String(HMACSHA256.HashData(_fingerprints, Encoding.UTF8.GetBytes($"{kind}\n{value}")));
}
