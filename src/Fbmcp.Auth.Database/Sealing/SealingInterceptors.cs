// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth.Keys;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace Fbmcp.Auth.Database;

/// <summary>Encrypts before a save.</summary>
internal sealed class SealOnSave(RowSealer sealer) : SaveChangesInterceptor
{
    // Saving without waiting is not possible here: the converter refuses a text that was not encrypted.
    public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(eventData);
        await sealer.SealAsync(eventData.Context!, cancellationToken).ConfigureAwait(false);
        return result;
    }
}

/// <summary>
/// Tells the encrypted texts of a record that was read whose they are. One for the whole program: Entity Framework builds
/// everything anew for each other one.
/// </summary>
internal sealed class OpenOnRead : IMaterializationInterceptor
{
    public static OpenOnRead Instance { get; } = new();

    public object InitializedInstance(MaterializationInterceptionData materializationData, object entity)
    {
        SealedShape shape = SealedShape.Of(materializationData.EntityType);
        string? row = null, owner = null;
        OwnerKeys? keys = null;
        foreach (SealedField f in shape.Fields)
        {
            if (f.Property.GetValue(entity) is not Sealed text)
            {
                continue;
            }
            keys ??= materializationData.Context.GetService<OwnerKeys>();
            owner ??= materializationData.GetPropertyValue<string>(SealedShape.OwnerProperty);
            row ??= shape.Row(entity);
            text.Found(keys, owner, f.Place(row));
        }
        return entity;
    }
}
