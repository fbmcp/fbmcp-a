// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Numerics;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Fbmcp.Integrity;

internal static partial class StartupIntegrity
{
    private static int _verified;

    [Obfuscation(Exclude = true, Feature = "renaming")]
    public static void VerifyOnStartup(string productName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(productName);
        if (Volatile.Read(ref _verified) == 1)
        {
            return;
        }

        VerifyCryptoSelfTest();

        string baseDir = AppContext.BaseDirectory;
        string manifestPath = Path.Combine(baseDir, "integrity.json");
        bool enforced = IsEnforcedBuild(typeof(StartupIntegrity).Assembly);
        if (!File.Exists(manifestPath))
        {
            if (enforced)
            {
                throw new InvalidOperationException($"Missing required integrity manifest at '{manifestPath}'.");
            }
            Volatile.Write(ref _verified, 1);
            return;
        }

        VerifyDirectory(baseDir, productName);
        Volatile.Write(ref _verified, 1);
    }

    internal static void VerifyDirectory(string directory, string expectedProduct)
    {
        string manifestPath = Path.Combine(directory, "integrity.json");
        if (!File.Exists(manifestPath))
        {
            throw new InvalidOperationException($"Missing required integrity manifest at '{manifestPath}'.");
        }

        (string pinnedKid, byte[] pubBytes) = ReadPinnedIntegrityKey(typeof(StartupIntegrity).Assembly);

        ManifestEnvelope? envelope = JsonSerializer.Deserialize(
            File.ReadAllText(manifestPath),
            IntegrityJsonContext.Default.ManifestEnvelope);
        if (envelope is null || string.IsNullOrWhiteSpace(envelope.Token) || string.IsNullOrWhiteSpace(envelope.Kid))
        {
            throw new InvalidOperationException("Integrity manifest envelope is malformed.");
        }

        if (!string.IsNullOrEmpty(pinnedKid) && !string.Equals(envelope.Kid, pinnedKid, StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"Integrity manifest signing key id '{envelope.Kid}' is not trusted.");
        }

        string[] parts = envelope.Token.Split('.', StringSplitOptions.None);
        if (parts.Length != 3 || !string.Equals(parts[0], "FBMINT1", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Integrity manifest token must use FBMINT1 format.");
        }

        if (!TryDecodeBase64Url(parts[1], out byte[] payloadBytes) ||
            !TryDecodeBase64Url(parts[2], out byte[] sigBytes) || sigBytes.Length != 64)
        {
            throw new InvalidOperationException("Integrity manifest contains invalid base64url data.");
        }

        byte[] signingInput = Encoding.UTF8.GetBytes($"{parts[0]}.{parts[1]}");
        if (!Ed25519Verifier.Verify(signingInput, sigBytes, pubBytes))
        {
            throw new InvalidOperationException("Integrity manifest Ed25519 signature verification failed.");
        }

        ManifestPayload? payload = JsonSerializer.Deserialize(
            payloadBytes,
            IntegrityJsonContext.Default.ManifestPayload);
        if (payload is null || payload.V != 1 ||
            !string.Equals(payload.Product, expectedProduct, StringComparison.Ordinal) ||
            !string.Equals(payload.Kid, envelope.Kid, StringComparison.Ordinal) ||
            payload.Files is null || payload.Files.Count == 0)
        {
            throw new InvalidOperationException("Integrity manifest payload is invalid or for an unexpected product.");
        }

        foreach ((string relPath, ManifestFileEntry entry) in payload.Files)
        {
            if (relPath.Contains("..", StringComparison.Ordinal) || Path.IsPathRooted(relPath))
            {
                throw new InvalidOperationException($"Integrity manifest contains unsafe relative path '{relPath}'.");
            }

            string fullPath = Path.Combine(directory, relPath.Replace('/', Path.DirectorySeparatorChar));
            if (!File.Exists(fullPath))
            {
                throw new InvalidOperationException($"Integrity manifest references missing file '{relPath}'.");
            }

            byte[] content = File.ReadAllBytes(fullPath);
            if (content.LongLength != entry.Size || !TryDecodeBase64Url(entry.Sha512, out byte[] expectedDigest))
            {
                throw new InvalidOperationException($"Integrity metadata mismatch for '{relPath}'.");
            }

            if (!CryptographicOperations.FixedTimeEquals(SHA512.HashData(content), expectedDigest))
            {
                throw new InvalidOperationException($"SHA-512 hash mismatch for '{relPath}'.");
            }
        }

        if (payload.IlHashes is { Count: > 0 })
        {
            VerifyIlHashes(directory, payload.IlHashes);
        }
    }

    private static (string Kid, byte[] PublicKey) ReadPinnedIntegrityKey(Assembly asm)
    {
        string kid = "";
        string pubHex = "";
        foreach (AssemblyMetadataAttribute attr in asm.GetCustomAttributes<AssemblyMetadataAttribute>())
        {
            if (string.Equals(attr.Key, "FbmcpIntegrityKeyId", StringComparison.Ordinal))
            {
                kid = attr.Value?.Trim() ?? "";
            }
            else if (string.Equals(attr.Key, "FbmcpIntegrityPublicKeyHex", StringComparison.Ordinal))
            {
                pubHex = attr.Value?.Trim() ?? "";
            }
        }

        if (pubHex.Length != 64)
        {
            throw new InvalidOperationException("No pinned integrity public key is configured in this build.");
        }

        try
        {
            return (kid, Convert.FromHexString(pubHex));
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException("Pinned integrity public key metadata is malformed.", ex);
        }
    }

    private static void VerifyIlHashes(string directory, Dictionary<string, string> ilHashes)
    {
        foreach ((string key, string expectedHex) in ilHashes)
        {
            int pipe = key.IndexOf('|', StringComparison.Ordinal);
            int sep = key.IndexOf("::", StringComparison.Ordinal);
            if (pipe <= 0 || sep <= pipe + 1)
            {
                throw new InvalidOperationException($"Malformed IL hash entry key '{key}'.");
            }

            string dllName = key[..pipe];
            string fullType = key[(pipe + 1)..sep];
            string methodName = key[(sep + 2)..];
            string dllPath = Path.Combine(directory, dllName);
            if (!File.Exists(dllPath))
            {
                throw new InvalidOperationException($"Missing assembly for IL verification: '{dllName}'.");
            }

            using FileStream fs = File.OpenRead(dllPath);
            using var pe = new PEReader(fs);
            MetadataReader mr = pe.GetMetadataReader();
            byte[]? ilBytes = FindMethodIlBytes(pe, mr, fullType, methodName);
            if (ilBytes is null)
            {
                throw new InvalidOperationException($"Protected method '{fullType}::{methodName}' not found in '{dllName}'.");
            }

            string actualHex = Convert.ToHexStringLower(SHA512.HashData(ilBytes));
            if (!string.Equals(actualHex, expectedHex, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"IL verification failed for '{fullType}::{methodName}' in '{dllName}'.");
            }
        }
    }

    private static byte[]? FindMethodIlBytes(PEReader pe, MetadataReader mr, string fullTypeName, string methodName)
    {
        int lastDot = fullTypeName.LastIndexOf('.');
        string ns = lastDot > 0 ? fullTypeName[..lastDot] : "";
        string name = lastDot > 0 ? fullTypeName[(lastDot + 1)..] : fullTypeName;

        foreach (TypeDefinitionHandle typeHandle in mr.TypeDefinitions)
        {
            TypeDefinition td = mr.GetTypeDefinition(typeHandle);
            if (!string.Equals(mr.GetString(td.Namespace), ns, StringComparison.Ordinal) ||
                !string.Equals(mr.GetString(td.Name), name, StringComparison.Ordinal))
            {
                continue;
            }

            foreach (MethodDefinitionHandle mh in td.GetMethods())
            {
                MethodDefinition md = mr.GetMethodDefinition(mh);
                if (string.Equals(mr.GetString(md.Name), methodName, StringComparison.Ordinal) && md.RelativeVirtualAddress != 0)
                {
                    return pe.GetMethodBody(md.RelativeVirtualAddress).GetILBytes();
                }
            }
        }
        return null;
    }

    private static bool IsEnforcedBuild(Assembly asm)
    {
        foreach (AssemblyMetadataAttribute attr in asm.GetCustomAttributes<AssemblyMetadataAttribute>())
        {
            if (string.Equals(attr.Key, "FbmcpIntegrityEnforce", StringComparison.Ordinal) &&
                string.Equals(attr.Value, "true", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static void VerifyCryptoSelfTest()
    {
        ReadOnlySpan<byte> pub =
        [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
            0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
        ];
        byte[] sig =
        [
            0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
            0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
            0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
            0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b
        ];
        if (!Ed25519Verifier.Verify(ReadOnlySpan<byte>.Empty, sig, pub))
        {
            throw new InvalidOperationException("Ed25519 positive self-test failed.");
        }

        sig[0] ^= 0x01;
        if (Ed25519Verifier.Verify(ReadOnlySpan<byte>.Empty, sig, pub))
        {
            throw new InvalidOperationException("Ed25519 negative self-test failed.");
        }
    }

    private static bool TryDecodeBase64Url(string input, out byte[] bytes)
    {
        bytes = [];
        if (string.IsNullOrEmpty(input))
        {
            return false;
        }

        string padded = input.Replace('-', '+').Replace('_', '/');
        int mod = padded.Length % 4;
        if (mod == 1)
        {
            return false;
        }
        if (mod == 2) padded += "==";
        else if (mod == 3) padded += "=";

        try
        {
            bytes = Convert.FromBase64String(padded);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    internal sealed class ManifestEnvelope
    {
        [JsonPropertyName("token")]
        public string Token { get; set; } = "";

        [JsonPropertyName("kid")]
        public string Kid { get; set; } = "";
    }

    internal sealed class ManifestPayload
    {
        [JsonPropertyName("v")]
        public int V { get; set; }

        [JsonPropertyName("product")]
        public string Product { get; set; } = "";

        [JsonPropertyName("version")]
        public string Version { get; set; } = "";

        [JsonPropertyName("kid")]
        public string Kid { get; set; } = "";

        [JsonPropertyName("iat")]
        public long Iat { get; set; }

        [JsonPropertyName("files")]
        public Dictionary<string, ManifestFileEntry>? Files { get; set; }

        [JsonPropertyName("ilHashes")]
        public Dictionary<string, string>? IlHashes { get; set; }
    }

    internal sealed class ManifestFileEntry
    {
        [JsonPropertyName("sha512")]
        public string Sha512 { get; set; } = "";

        [JsonPropertyName("size")]
        public long Size { get; set; }
    }

    [JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
    [JsonSerializable(typeof(ManifestEnvelope))]
    [JsonSerializable(typeof(ManifestPayload))]
    [JsonSerializable(typeof(ManifestFileEntry))]
    internal sealed partial class IntegrityJsonContext : JsonSerializerContext;
}

internal static class Ed25519Verifier
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger L =
        (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);
    private static readonly BigInteger D = ModP(-121665 * ModInverse(121666, P));
    private static readonly BigInteger TwoD = ModP(2 * D);
    private static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) >> 2, P);
    private static readonly BigInteger PMinus5Over8 = (P - 5) >> 3;
    private static readonly Point BasePoint = CreateBasePoint();

    [Obfuscation(Exclude = true, Feature = "renaming")]
    public static bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        if (signature.Length != 64 || publicKey.Length != 32 ||
            !TryDecodePoint(publicKey, out Point aPoint) ||
            !TryDecodePoint(signature[..32], out Point rPoint))
        {
            return false;
        }

        BigInteger s = FromLittleEndian(signature[32..]);
        if (s >= L)
        {
            return false;
        }

        byte[] kInput = new byte[64 + message.Length];
        signature[..32].CopyTo(kInput);
        publicKey.CopyTo(kInput.AsSpan(32));
        message.CopyTo(kInput.AsSpan(64));
        Span<byte> kDigest = stackalloc byte[64];
        SHA512.HashData(kInput, kDigest);
        BigInteger k = FromLittleEndian(kDigest) % L;

        Point left = ScalarMul(BasePoint, s);
        Point right = Add(rPoint, ScalarMul(aPoint, k));
        return PointEquals(left, right);
    }

    private readonly record struct Point(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);

    private static Point CreateBasePoint()
    {
        BigInteger y = ModP(4 * ModInverse(5, P));
        BigInteger x = RecoverX(y, false);
        return new Point(x, y, BigInteger.One, ModP(x * y));
    }

    private static bool TryDecodePoint(ReadOnlySpan<byte> encoded, out Point point)
    {
        point = default;
        byte[] copy = encoded.ToArray();
        bool xOdd = (copy[31] & 0x80) != 0;
        copy[31] &= 0x7F;
        BigInteger y = FromLittleEndian(copy);
        if (y >= P) return false;

        BigInteger y2 = ModP(y * y);
        BigInteger u = ModP(y2 - 1);
        BigInteger v = ModP(D * y2 + 1);
        BigInteger x2 = ModP(u * ModInverse(v, P));
        if (x2.IsZero)
        {
            if (xOdd) return false;
            point = new Point(BigInteger.Zero, y, BigInteger.One, BigInteger.Zero);
            return true;
        }

        BigInteger x = BigInteger.ModPow(x2, PMinus5Over8, P);
        x = ModP(x * u * ModInverse(v, P));
        if (ModP(v * x * x) != u)
        {
            x = ModP(x * SqrtM1);
            if (ModP(v * x * x) != u) return false;
        }

        if (x.IsEven == xOdd) x = ModP(P - x);
        point = new Point(x, y, BigInteger.One, ModP(x * y));
        return true;
    }

    private static BigInteger RecoverX(BigInteger y, bool xOdd)
    {
        BigInteger y2 = ModP(y * y);
        BigInteger u = ModP(y2 - 1);
        BigInteger v = ModP(D * y2 + 1);
        BigInteger x2 = ModP(u * ModInverse(v, P));
        BigInteger x = BigInteger.ModPow(x2, (P + 3) >> 3, P);
        if (ModP(x * x - x2) != 0) x = ModP(x * SqrtM1);
        if (x.IsEven == xOdd) x = ModP(P - x);
        return x;
    }

    private static Point ScalarMul(Point p, BigInteger scalar)
    {
        Point result = new(BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);
        Point addend = p;
        while (scalar > 0)
        {
            if (!scalar.IsEven) result = Add(result, addend);
            addend = Double(addend);
            scalar >>= 1;
        }
        return result;
    }

    private static Point Double(Point p) => Add(p, p);

    private static Point Add(Point a, Point b)
    {
        BigInteger A = ModP((a.Y - a.X) * (b.Y - b.X));
        BigInteger B = ModP((a.Y + a.X) * (b.Y + b.X));
        BigInteger C = ModP(a.T * TwoD * b.T);
        BigInteger DVal = ModP(2 * a.Z * b.Z);
        BigInteger E = ModP(B - A);
        BigInteger F = ModP(DVal - C);
        BigInteger G = ModP(DVal + C);
        BigInteger H = ModP(B + A);
        return new Point(ModP(E * F), ModP(G * H), ModP(F * G), ModP(E * H));
    }

    private static bool PointEquals(Point a, Point b)
    {
        BigInteger x1 = ModP(a.X * b.Z);
        BigInteger x2 = ModP(b.X * a.Z);
        BigInteger y1 = ModP(a.Y * b.Z);
        BigInteger y2 = ModP(b.Y * a.Z);
        return x1 == x2 && y1 == y2;
    }

    private static BigInteger ModP(BigInteger v)
    {
        BigInteger r = v % P;
        return r.Sign < 0 ? r + P : r;
    }

    private static BigInteger ModInverse(BigInteger a, BigInteger m) => BigInteger.ModPow(ModP(a), m - 2, m);

    private static BigInteger FromLittleEndian(ReadOnlySpan<byte> bytes) => new(bytes, isUnsigned: true, isBigEndian: false);
}
