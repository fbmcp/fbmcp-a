// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Reflection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;

namespace Fbmcp.Auth.Database;

/// <summary>Which properties of a record are encrypted, whose it is, and what its row is called.</summary>
internal sealed class SealedShape
{
    internal const string OwnerProperty = "OwnerId";

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<IReadOnlyEntityType, SealedShape> Shapes = [];

    private readonly PropertyInfo[] _key;

    private SealedShape(IReadOnlyEntityType type)
    {
        Fields =
        [
            .. type.GetProperties().Where(p => p.ClrType == typeof(Sealed))
                .Select(p => new SealedField(p.Name, p.PropertyInfo!, $"{type.GetTableName()}.{p.GetColumnName()}")),
        ];
        Owner = type.FindProperty(OwnerProperty);
        // What a function of the database gives out has no key, and nothing that is opened by itself.
        _key = Fields.Count == 0 ? [] : [.. (type.FindPrimaryKey() ?? throw new InvalidOperationException($"{type.DisplayName()} has encrypted texts and no key, so they have no place."))
            .Properties.Select(p => p.PropertyInfo ?? throw new InvalidOperationException($"The key of {type.DisplayName()} is no property."))];
        if (Fields.Count > 0 && Owner is null)
        {
            throw new InvalidOperationException($"{type.DisplayName()} has encrypted texts and no {OwnerProperty}, so there is no key for them.");
        }
    }

    public IReadOnlyList<SealedField> Fields { get; }

    public IReadOnlyProperty? Owner { get; }

    public static SealedShape Of(IReadOnlyEntityType type) => Shapes.GetValue(type, t => new SealedShape(t));

    /// <summary>The row of a record, in the one way it is always written.</summary>
    public string Row(object record) => Row(_key.Select(k => k.GetValue(record)));

    public static string Row(IEnumerable<object?> key) => string.Join('/', key.Select(k => k switch
    {
        string s => s,
        Guid g => g.ToString("D"),
        bool b => b ? "true" : "false",
        IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
        _ => throw new InvalidOperationException("A key of this kind has no written form here."),
    }));
}

/// <param name="Column">Table and column.</param>
internal sealed record SealedField(string Name, PropertyInfo Property, string Column)
{
    public string Place(string row) => $"{Column}/{row}";
}
