// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Fbmcp.Auth.Database;

/// <summary>
/// Says that an owner has a key at the key service, and which. When that key is missing or another one there, this stops
/// a new one from being made: it would leave the owner's data unreadable without anybody noticing.
/// </summary>
public sealed class OwnerKeyMark
{
    public const string Table = "owner_keys";

    public string OwnerId { get; set; } = "";
    public string Mark { get; set; } = "";
}

public static class SealingModel
{
    /// <summary>Every <see cref="Sealed"/> property is a text column that holds it encrypted.</summary>
    public static void UseSealed(this ModelConfigurationBuilder configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        configuration.Properties<Sealed>().HaveConversion<SealedConverter, SealedComparer>().HaveColumnType("text");
    }

    /// <summary>The table of the owners who have a key.</summary>
    public static void AddOwnerKeys(this ModelBuilder model)
    {
        ArgumentNullException.ThrowIfNull(model);
        model.Entity<OwnerKeyMark>(e =>
        {
            e.ToTable(OwnerKeyMark.Table);
            e.HasKey(x => x.OwnerId);
            e.Property(x => x.OwnerId).HasMaxLength(200);
            e.Property(x => x.Mark).HasMaxLength(32);
            e.Property<DateTime>("CreatedAt").HasDefaultValueSql("now()");
        });
    }
}
