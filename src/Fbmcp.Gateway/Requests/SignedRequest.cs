// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Fbmcp.Gateway.Requests;

/// <summary>
/// The signature of one request: the browser signs the method, the address, the body, the time and a number that it uses once.
/// </summary>
internal sealed record SignedRequest(byte[] Signature, byte[] BodyHash, DateTimeOffset At, string Number)
{
    public const string SignatureHeader = "X-Fbmcp-Signature";
    public const string BodyHeader = "X-Fbmcp-Body";
    public const string TimeHeader = "X-Fbmcp-Time";
    public const string NumberHeader = "X-Fbmcp-Number";

    /// <summary>How far the time of a request may be from the gateway's.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromSeconds(60);

    /// <summary>Null when a part is missing or has the wrong form.</summary>
    public static SignedRequest? Read(IHeaderDictionary headers)
    {
        byte[] signature = new byte[64], body = new byte[32], number = new byte[16];
        string text = headers[NumberHeader].ToString();
        return Bytes(headers[SignatureHeader].ToString(), signature) && Bytes(headers[BodyHeader].ToString(), body) && Bytes(text, number)
            && long.TryParse(headers[TimeHeader].ToString(), NumberStyles.None, CultureInfo.InvariantCulture, out long at) && at < 100_000_000_000_000
            ? new SignedRequest(signature, body, DateTimeOffset.FromUnixTimeMilliseconds(at), text)
            : null;
    }

    /// <summary>The text that is signed.</summary>
    public string Text(string method, string target) =>
        $"fbmcp-request-1\n{method}\n{target}\n{Base64Url.EncodeToString(BodyHash)}\n{At.ToUnixTimeMilliseconds()}\n{Number}";

    public bool IsSignedBy(byte[] publicKey, string method, string target)
    {
        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(publicKey, out _);
        return key.VerifyData(Encoding.UTF8.GetBytes(Text(method, target)), Signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    private static bool Bytes(string text, byte[] into) =>
        text.Length == Base64Url.GetEncodedLength(into.Length) && Base64Url.TryDecodeFromChars(text, into, out int written) && written == into.Length;
}
