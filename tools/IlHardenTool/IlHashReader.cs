// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;

namespace IlHardenTool;

internal static class IlHashReader
{
    public static Dictionary<string, string> ComputeIlHashes(string publishDir, string assemblyName)
    {
        (string FullTypeName, string MethodName)[] wanted =
        [
            ("Fbmcp.Integrity.StartupIntegrity", "VerifyOnStartup"),
            ("Fbmcp.Integrity.Ed25519Verifier", "Verify"),
        ];

        string dllPath = Path.Combine(publishDir, assemblyName);
        if (!File.Exists(dllPath))
        {
            throw new FileNotFoundException($"Expected assembly not found: {dllPath}");
        }

        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        using FileStream fs = File.OpenRead(dllPath);
        using var pe = new PEReader(fs);
        MetadataReader mr = pe.GetMetadataReader();

        foreach ((string fullTypeName, string methodName) in wanted)
        {
            byte[]? ilBytes = FindMethodIlBytes(pe, mr, fullTypeName, methodName);
            if (ilBytes is null)
            {
                throw new InvalidOperationException($"Could not locate method {fullTypeName}::{methodName} in {dllPath}");
            }
            result[$"{assemblyName}|{fullTypeName}::{methodName}"] = Convert.ToHexStringLower(SHA512.HashData(ilBytes));
        }

        return result;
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
}
