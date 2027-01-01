// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;

namespace Fbmcp.Accounts;

/// <summary>What is stored and handed out here: encrypted texts, and marks that nobody else can make.</summary>
internal sealed class Secrets
{
    private readonly byte[] _seal, _mark;

    public Secrets(AccountsOptions options)
    {
        _seal = HKDF.DeriveKey(HashAlgorithmName.SHA256, options.Key, 32, info: "fbmcp-accounts seal"u8.ToArray());
        _mark = HKDF.DeriveKey(HashAlgorithmName.SHA256, options.Key, 32, info: "fbmcp-accounts mark"u8.ToArray());
    }

    /// <summary>Encrypts a text for the one row it is in: moved to another row, it opens no more.</summary>
    public byte[] Seal(string text, Guid row)
    {
        byte[] plain = Encoding.UTF8.GetBytes(text), sealedText = new byte[12 + plain.Length + 16];
        RandomNumberGenerator.Fill(sealedText.AsSpan(0, 12));
        using var aes = new AesGcm(_seal, 16);
        aes.Encrypt(sealedText.AsSpan(0, 12), plain, sealedText.AsSpan(12, plain.Length), sealedText.AsSpan(12 + plain.Length), row.ToByteArray());
        return sealedText;
    }

    public string Open(byte[] sealedText, Guid row)
    {
        byte[] plain = new byte[sealedText.Length - 28];
        using var aes = new AesGcm(_seal, 16);
        aes.Decrypt(sealedText.AsSpan(0, 12), sealedText.AsSpan(12, plain.Length), sealedText.AsSpan(12 + plain.Length), plain, row.ToByteArray());
        return Encoding.UTF8.GetString(plain);
    }

    /// <summary>Always the same for the same text, and nobody without the key can find out for which.</summary>
    public byte[] Mark(string purpose, string text) => HMACSHA256.HashData(_mark, Encoding.UTF8.GetBytes(purpose + "\n" + text));

    /// <summary>An email address as rows are found by it.</summary>
    public byte[] MarkOf(string email) => Mark("email", email);
}
