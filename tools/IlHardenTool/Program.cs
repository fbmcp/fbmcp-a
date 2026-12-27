// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Text.Json;

namespace IlHardenTool;

internal static class Program
{
    public static int Main(string[] args)
    {
        if (args.Length < 4)
        {
            Console.Error.WriteLine("Usage: IlHardenTool --obfuscate|--il-hashes <publishDir> --assembly <dllName> [--seed <int>]");
            return 1;
        }

        string mode = args[0];
        string publishDir = Path.GetFullPath(args[1]);
        string? assemblyName = null;
        int seed = 1;

        for (int i = 2; i < args.Length - 1; i++)
        {
            if (args[i] == "--assembly")
            {
                assemblyName = args[++i];
            }
            else if (args[i] == "--seed" && int.TryParse(args[i + 1], out int parsed))
            {
                seed = parsed;
                i++;
            }
        }

        if (string.IsNullOrWhiteSpace(assemblyName))
        {
            Console.Error.WriteLine("Missing --assembly <dllName>");
            return 1;
        }

        if (string.Equals(mode, "--obfuscate", StringComparison.Ordinal))
        {
            IlObfuscator.ObfuscateAssembly(publishDir, assemblyName, seed);
            return 0;
        }

        if (string.Equals(mode, "--il-hashes", StringComparison.Ordinal))
        {
            Dictionary<string, string> hashes = IlHashReader.ComputeIlHashes(publishDir, assemblyName);
            Console.WriteLine(JsonSerializer.Serialize(hashes));
            return 0;
        }

        Console.Error.WriteLine($"Unknown mode: {mode}");
        return 1;
    }
}
