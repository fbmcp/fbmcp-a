// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Runtime.CompilerServices;
using System.Text;
using Mono.Cecil;
using Mono.Cecil.Cil;
using Mono.Cecil.Rocks;

namespace IlHardenTool;

internal static class IlObfuscator
{
    public static void ObfuscateAssembly(string publishDir, string assemblyName, int seed)
    {
        string fullPath = Path.Combine(publishDir, assemblyName);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"Expected assembly not found: {fullPath}");
        }

        using var resolver = new DefaultAssemblyResolver();
        resolver.AddSearchDirectory(publishDir);
        string? runtimeDir = Path.GetDirectoryName(typeof(object).Assembly.Location);
        if (!string.IsNullOrEmpty(runtimeDir))
        {
            resolver.AddSearchDirectory(runtimeDir);
        }

        // nosemgrep: csharp.lang.security.filesystem.unsafe-path-combine.unsafe-path-combine -- a build tool that reads the build output
        byte[] original = File.ReadAllBytes(fullPath);
        using var ms = new MemoryStream(original);
        using var asm = AssemblyDefinition.ReadAssembly(
            ms,
            new ReaderParameters { AssemblyResolver = resolver, ReadSymbols = false });

        ObfuscateModule(asm.MainModule, seed);

        string tmpPath = fullPath + ".tmp";
        asm.Write(tmpPath, new WriterParameters { WriteSymbols = false });
        File.Move(tmpPath, fullPath, overwrite: true);
    }

    private static void ObfuscateModule(ModuleDefinition module, int seed)
    {
        byte key = (byte)((seed & 0x7f) | 0x35);
        var blob = new MemoryStream();
        var targetTypes = module.GetTypes()
            .Where(t => IsHardenedNamespace(GetRootNamespace(t)) && !HasObfuscationExclude(t))
            .ToList();

        var stringReplacements = new List<(MethodDefinition Method, Instruction Instr, int Offset, int Length)>();
        foreach (TypeDefinition type in targetTypes)
        {
            foreach (MethodDefinition method in type.Methods)
            {
                if (!method.HasBody)
                {
                    continue;
                }
                foreach (Instruction instr in method.Body.Instructions)
                {
                    if (instr.OpCode == OpCodes.Ldstr && instr.Operand is string s && s.Length > 0)
                    {
                        byte[] utf8 = Encoding.UTF8.GetBytes(s);
                        int offset = (int)blob.Position;
                        for (int i = 0; i < utf8.Length; i++)
                        {
                            blob.WriteByte((byte)(utf8[i] ^ ((i * 73 + offset + key) & 0xff)));
                        }
                        stringReplacements.Add((method, instr, offset, utf8.Length));
                    }
                }
            }
        }

        if (stringReplacements.Count > 0)
        {
            MethodDefinition decoder = InjectStringDecoder(module, blob.ToArray(), key);
            foreach (var group in stringReplacements.GroupBy(x => x.Method))
            {
                MethodDefinition method = group.Key;
                method.Body.SimplifyMacros();
                ILProcessor il = method.Body.GetILProcessor();
                foreach ((_, Instruction instr, int offset, int length) in group)
                {
                    Instruction loadOff = il.Create(OpCodes.Ldc_I4, offset);
                    Instruction loadLen = il.Create(OpCodes.Ldc_I4, length);
                    Instruction callDec = il.Create(OpCodes.Call, decoder);

                    instr.OpCode = loadOff.OpCode;
                    instr.Operand = loadOff.Operand;
                    il.InsertAfter(instr, loadLen);
                    il.InsertAfter(loadLen, callDec);
                }
                method.Body.MaxStackSize += 2;
                method.Body.OptimizeMacros();
            }
        }

        int counter = 0;
        foreach (TypeDefinition type in targetTypes)
        {
            foreach (FieldDefinition field in type.Fields)
            {
                if (!field.IsPrivate ||
                    field.IsSpecialName ||
                    field.IsRuntimeSpecialName ||
                    IsCompilerGenerated(field.Name) ||
                    HasObfuscationExclude(field))
                {
                    continue;
                }
                field.Name = $"_f{counter++:x}";
            }

            foreach (MethodDefinition method in type.Methods)
            {
                if (!method.IsPrivate ||
                    method.IsConstructor ||
                    method.IsVirtual ||
                    method.HasOverrides ||
                    method.IsSpecialName ||
                    method.IsRuntimeSpecialName ||
                    method.IsPInvokeImpl ||
                    IsCompilerGenerated(method.Name) ||
                    HasModuleInitializer(method) ||
                    HasObfuscationExclude(method))
                {
                    continue;
                }
                method.Name = $"_m{counter++:x}";
            }
        }
    }

    private static string? GetRootNamespace(TypeDefinition type)
    {
        TypeDefinition cur = type;
        while (cur.DeclaringType is not null)
        {
            cur = cur.DeclaringType;
        }
        return cur.Namespace;
    }

    private static bool IsHardenedNamespace(string? ns) =>
        !string.IsNullOrEmpty(ns) &&
        (ns.StartsWith("Fbmcp.", StringComparison.Ordinal) &&
         !ns.StartsWith("Fbmcp.Internal", StringComparison.Ordinal));

    private static bool IsCompilerGenerated(string name) =>
        name.StartsWith('<') || name.Contains('$', StringComparison.Ordinal);

    private static bool HasModuleInitializer(MethodDefinition member) =>
        member.HasCustomAttributes &&
        member.CustomAttributes.Any(a =>
            a.AttributeType.FullName == "System.Runtime.CompilerServices.ModuleInitializerAttribute");

    private static bool HasObfuscationExclude(IMemberDefinition member)
    {
        if (!member.HasCustomAttributes)
        {
            return false;
        }
        foreach (CustomAttribute attr in member.CustomAttributes)
        {
            if (attr.AttributeType.FullName == "System.Reflection.ObfuscationAttribute")
            {
                CustomAttributeNamedArgument exclude = attr.Properties.FirstOrDefault(p => p.Name == "Exclude");
                if (exclude.Name == "Exclude" && exclude.Argument.Value is bool b && b)
                {
                    return true;
                }
            }
        }
        return false;
    }

    private static MethodDefinition InjectStringDecoder(ModuleDefinition module, byte[] encryptedBlob, byte key)
    {
        TypeReference objectRef = module.TypeSystem.Object;
        TypeReference valueTypeRef = module.ImportReference(typeof(ValueType));
        TypeReference byteRef = module.TypeSystem.Byte;
        TypeReference intRef = module.TypeSystem.Int32;
        TypeReference stringRef = module.TypeSystem.String;
        var byteArrayRef = new ArrayType(byteRef);

        var holderStruct = new TypeDefinition(
            "",
            "_B0",
            TypeAttributes.NestedPrivate | TypeAttributes.ExplicitLayout | TypeAttributes.Sealed | TypeAttributes.AnsiClass,
            valueTypeRef)
        {
            PackingSize = 1,
            ClassSize = encryptedBlob.Length,
        };

        var decoderType = new TypeDefinition(
            "Fbmcp.Internal",
            "_S",
            TypeAttributes.NotPublic | TypeAttributes.Abstract | TypeAttributes.Sealed | TypeAttributes.AutoLayout | TypeAttributes.AnsiClass,
            objectRef);

        decoderType.NestedTypes.Add(holderStruct);
        module.Types.Add(decoderType);

        var dataField = new FieldDefinition(
            "_d",
            FieldAttributes.Private | FieldAttributes.Static | FieldAttributes.HasFieldRVA,
            holderStruct)
        {
            InitialValue = encryptedBlob,
        };
        decoderType.Fields.Add(dataField);

        var rawField = new FieldDefinition(
            "_r",
            FieldAttributes.Private | FieldAttributes.Static | FieldAttributes.InitOnly,
            byteArrayRef);
        decoderType.Fields.Add(rawField);

        MethodReference initArrayRef = module.ImportReference(
            typeof(RuntimeHelpers).GetMethod(
                nameof(RuntimeHelpers.InitializeArray),
                [typeof(Array), typeof(RuntimeFieldHandle)])!);

        var cctor = new MethodDefinition(
            ".cctor",
            MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.HideBySig | MethodAttributes.SpecialName | MethodAttributes.RTSpecialName,
            module.TypeSystem.Void);
        ILProcessor ccIl = cctor.Body.GetILProcessor();
        ccIl.Emit(OpCodes.Ldc_I4, encryptedBlob.Length);
        ccIl.Emit(OpCodes.Newarr, byteRef);
        ccIl.Emit(OpCodes.Dup);
        ccIl.Emit(OpCodes.Ldtoken, dataField);
        ccIl.Emit(OpCodes.Call, initArrayRef);
        ccIl.Emit(OpCodes.Stsfld, rawField);
        ccIl.Emit(OpCodes.Ret);
        decoderType.Methods.Add(cctor);

        MethodReference getUtf8Ref = module.ImportReference(typeof(Encoding).GetProperty(nameof(Encoding.UTF8))!.GetGetMethod()!);
        MethodReference getStringRef = module.ImportReference(typeof(Encoding).GetMethod(nameof(Encoding.GetString), [typeof(byte[])])!);

        var decode = new MethodDefinition(
            "D",
            MethodAttributes.Assembly | MethodAttributes.Static | MethodAttributes.HideBySig,
            stringRef);
        var pOff = new ParameterDefinition("o", ParameterAttributes.None, intRef);
        var pLen = new ParameterDefinition("l", ParameterAttributes.None, intRef);
        decode.Parameters.Add(pOff);
        decode.Parameters.Add(pLen);

        var vBuf = new VariableDefinition(byteArrayRef);
        var vIdx = new VariableDefinition(intRef);
        decode.Body.Variables.Add(vBuf);
        decode.Body.Variables.Add(vIdx);
        decode.Body.InitLocals = true;

        ILProcessor il = decode.Body.GetILProcessor();
        il.Emit(OpCodes.Ldarg, pLen);
        il.Emit(OpCodes.Newarr, byteRef);
        il.Emit(OpCodes.Stloc, vBuf);
        il.Emit(OpCodes.Ldc_I4_0);
        il.Emit(OpCodes.Stloc, vIdx);

        Instruction loopCond = il.Create(OpCodes.Ldloc, vIdx);
        Instruction loopStart = il.Create(OpCodes.Ldloc, vBuf);

        il.Emit(OpCodes.Br, loopCond);

        il.Append(loopStart);
        il.Emit(OpCodes.Ldloc, vIdx);
        il.Emit(OpCodes.Ldsfld, rawField);
        il.Emit(OpCodes.Ldarg, pOff);
        il.Emit(OpCodes.Ldloc, vIdx);
        il.Emit(OpCodes.Add);
        il.Emit(OpCodes.Ldelem_U1);
        il.Emit(OpCodes.Ldloc, vIdx);
        il.Emit(OpCodes.Ldc_I4, 73);
        il.Emit(OpCodes.Mul);
        il.Emit(OpCodes.Ldarg, pOff);
        il.Emit(OpCodes.Add);
        il.Emit(OpCodes.Ldc_I4, (int)key);
        il.Emit(OpCodes.Add);
        il.Emit(OpCodes.Ldc_I4, 0xff);
        il.Emit(OpCodes.And);
        il.Emit(OpCodes.Xor);
        il.Emit(OpCodes.Conv_U1);
        il.Emit(OpCodes.Stelem_I1);

        il.Emit(OpCodes.Ldloc, vIdx);
        il.Emit(OpCodes.Ldc_I4_1);
        il.Emit(OpCodes.Add);
        il.Emit(OpCodes.Stloc, vIdx);

        il.Append(loopCond);
        il.Emit(OpCodes.Ldarg, pLen);
        il.Emit(OpCodes.Blt, loopStart);

        il.Emit(OpCodes.Call, getUtf8Ref);
        il.Emit(OpCodes.Ldloc, vBuf);
        il.Emit(OpCodes.Callvirt, getStringRef);
        il.Emit(OpCodes.Ret);

        decoderType.Methods.Add(decode);
        return decode;
    }
}
