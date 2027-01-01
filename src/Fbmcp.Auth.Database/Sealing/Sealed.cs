// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using Fbmcp.Auth.Keys;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace Fbmcp.Auth.Database;

/// <summary>
/// A text that the database only holds encrypted, with its owner's key and for its own place there. A plain text becomes
/// one by itself and is encrypted when its row is saved. A stored one opens when <see cref="Text"/> is read.
/// </summary>
/// <remarks>The database cannot search it, sort by it or work with it; a query that would need to does not compile or fails.</remarks>
public sealed class Sealed : IEquatable<Sealed>
{
    private readonly string? _stored;
    private string? _text;
    private OwnerKeys? _keys;

    private Sealed(string? text, string? stored) => (_text, _stored) = (text, stored);

    /// <summary>The text itself.</summary>
    /// <exception cref="KeysUnavailableException">The key service cannot be asked.</exception>
    public string Text => _text ??= Open();

    internal string? Owner { get; private set; }

    internal string? Place { get; private set; }

    /// <summary>What the database holds; null: it was not encrypted yet.</summary>
    internal string? Stored => _stored;

    [return: NotNullIfNotNull(nameof(text))]
    public static implicit operator Sealed?(string? text) => text is null ? null : new Sealed(text, null);

    [return: NotNullIfNotNull(nameof(text))]
    public static Sealed? FromString(string? text) => text;

    /// <summary>Two are equal when their texts are. Those that are stored the same way need not be opened for it.</summary>
    public bool Equals(Sealed? other) =>
        ReferenceEquals(this, other) || (other is not null && ((_stored is not null && _stored == other._stored) || Text == other.Text));

    public override bool Equals(object? obj) => Equals(obj as Sealed);

    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Text);

    /// <summary>Never the text: this is what a log would show.</summary>
    public override string ToString() => "(encrypted)";

    internal static Sealed FromStored(string stored) => new(null, stored);

    internal static Sealed Close(string text, OwnerKey key, string owner, string place) =>
        new(text, key.Seal(text, place)) { Owner = owner, Place = place };

    /// <summary>Tells a stored text where it was found, which it needs to open.</summary>
    internal void Found(OwnerKeys keys, string owner, string place) => (_keys, Owner, Place) = (keys, owner, place);

    private string Open()
    {
        if (_keys is null || Owner is null || Place is null)
        {
            throw new InvalidOperationException("Only the texts of whole records can be opened. Load the record and not the column alone.");
        }
        OwnerKey key = _keys.Find(Owner) ?? throw new CryptographicException($"The key of the owner of {Place} is gone.");
        return key.Open(_stored!, Place);
    }
}

/// <summary>To and from the column. A text that nobody encrypted never gets past it.</summary>
internal sealed class SealedConverter() : ValueConverter<Sealed, string>(
    s => Store(s), s => Sealed.FromStored(s))
{
    private static string Store(Sealed s) =>
        s.Stored ?? throw new InvalidOperationException("A text that has to be encrypted was about to be stored or searched as it is. SealAsync encrypts one outside SaveChangesAsync.");
}

internal sealed class SealedComparer() : ValueComparer<Sealed>((a, b) => a == null ? b == null : a.Equals(b), _ => 0, s => s);
