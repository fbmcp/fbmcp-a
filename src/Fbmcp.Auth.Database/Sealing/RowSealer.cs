// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Linq.Expressions;
using System.Security.Cryptography;
using Fbmcp.Auth.Keys;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;

namespace Fbmcp.Auth.Database;

/// <summary>Encrypts what one scope saves.</summary>
public sealed class RowSealer(OwnerKeys keys, DatabaseSession session)
{
    /// <summary>The key of an owner, made when they have none, for a fingerprint or a text.</summary>
    /// <exception cref="CryptographicException">They had one, and it is gone or another one.</exception>
    public async Task<OwnerKey> KeyAsync(DbContext db, string owner, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        OwnerKey? key = await keys.FindAsync(owner, ct).ConfigureAwait(false);
        if (key is { Confirmed: true })
        {
            return key;
        }
        string? mark = await db.Set<OwnerKeyMark>().AsNoTracking().Where(k => k.OwnerId == owner).Select(k => k.Mark).SingleOrDefaultAsync(ct).ConfigureAwait(false);
        if (mark is null)
        {
            if (db is ITeamDatabase)
            {
                // Who helps an owner never makes a key for them. An owner who invited someone has one.
                throw new CryptographicException("The owner of this record has no key that this user may know of.");
            }
            key ??= await keys.MakeAsync(owner, ct).ConfigureAwait(false);
            // Someone else may do the same at this moment, with the same key.
            await db.Database.ExecuteSqlAsync($"INSERT INTO owner_keys (owner_id, mark) VALUES ({owner}, {key.Mark}) ON CONFLICT DO NOTHING", ct).ConfigureAwait(false);
            // Not confirmed: this may still be rolled back.
            return key;
        }
        if (key?.Mark != mark)
        {
            throw new CryptographicException(key is null
                ? "The key service has lost the key of an owner whose data is encrypted. Bring its backup back; no new key is made."
                : "The key service has another key for an owner than the one their data was encrypted with. Bring its backup back.");
        }
        key.Confirmed = true;
        return key;
    }

    internal async Task SealAsync(DbContext db, CancellationToken ct)
    {
        foreach (EntityEntry e in db.ChangeTracker.Entries().Where(e => e.State is EntityState.Added or EntityState.Modified).ToList())
        {
            SealedShape shape = SealedShape.Of(e.Metadata);
            if (shape.Fields.Count == 0)
            {
                continue;
            }
            // A record that goes to another owner needs their key for everything in it.
            bool moved = e.State == EntityState.Modified && e.Properties.Any(p => p.IsModified && (p.Metadata.IsForeignKey() || p.Metadata.Name == SealedShape.OwnerProperty));
            string? owner = null, row = null;
            foreach (SealedField f in shape.Fields)
            {
                PropertyEntry p = e.Property(f.Name);
                if (p.CurrentValue is not Sealed text || !(e.State == EntityState.Added || p.IsModified || moved))
                {
                    continue;
                }
                owner ??= await OwnerOf(db, e, ct).ConfigureAwait(false);
                row ??= shape.Row(e.Entity);
                if (text.Stored is not null && text.Owner == owner && text.Place == f.Place(row))
                {
                    continue;
                }
                OwnerKey key = await KeyAsync(db, owner, ct).ConfigureAwait(false);
                // Past the change tracker, for which both texts are the same.
                f.Property.SetValue(e.Entity, Sealed.Close(text.Text, key, owner, f.Place(row)));
                if (e.State == EntityState.Modified)
                {
                    p.IsModified = true;
                }
            }
        }
    }

    /// <summary>The owner of a record that is about to be saved. The database fills most of them in itself, but only then.</summary>
    private async Task<string> OwnerOf(DbContext db, EntityEntry e, CancellationToken ct)
    {
        if (session.Owners is [var only] && db is not ITeamDatabase)
        {
            // Nobody writes a row of someone else.
            return only;
        }
        IProperty property = e.Metadata.FindProperty(SealedShape.OwnerProperty)!;
        if (property.ValueGenerated == ValueGenerated.Never)
        {
            return e.Property(SealedShape.OwnerProperty).CurrentValue as string is { Length: > 0 } own ? own : throw new InvalidOperationException($"{e.Metadata.DisplayName()} has no owner.");
        }
        foreach (IForeignKey fk in e.Metadata.GetForeignKeys().Where(f => f.IsRequired && f.PrincipalEntityType.FindProperty(SealedShape.OwnerProperty) is not null))
        {
            object?[] of = [.. fk.Properties.Select(p => e.Property(p.Name).CurrentValue)];
            object? parent = await db.FindAsync(fk.PrincipalEntityType.ClrType, of, ct).ConfigureAwait(false);
            if (parent is not null)
            {
                return db.Entry(parent) is { State: EntityState.Unchanged } known && known.Property(SealedShape.OwnerProperty).CurrentValue is string owner
                    ? owner : await OwnerOf(db, db.Entry(parent), ct).ConfigureAwait(false);
            }
        }
        throw new InvalidOperationException($"{e.Metadata.DisplayName()} belongs to nobody.");
    }
}

public static class SealingQueries
{
    /// <summary>The key of an owner, for a fingerprint.</summary>
    public static Task<OwnerKey> OwnerKeyAsync(this DbContext db, string owner, CancellationToken ct) =>
        db.GetService<RowSealer>().KeyAsync(db, owner, ct);

    /// <summary>
    /// Encrypts texts for another owner, after their rows were given to that owner in the same transaction. Until then nobody
    /// can read them, so the transaction must end with this.
    /// </summary>
    /// <param name="where">The records, each with the condition in SQL that finds them. <c>@id</c> in it is <paramref name="id"/>.</param>
    public static async Task GiveTextsAsync<TId>(this DbContext db, string from, string to, IReadOnlyDictionary<Type, string> where, TId id, CancellationToken ct)
        where TId : notnull
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(where);
        if (db.Database.CurrentTransaction is null)
        {
            throw new InvalidOperationException("Texts change their owner together with their rows, in one transaction.");
        }
        await SealedSetup.GiveAsync(
            db, await db.OwnerKeyAsync(from, ct).ConfigureAwait(false), await db.OwnerKeyAsync(to, ct).ConfigureAwait(false), to, where, new Npgsql.NpgsqlParameter("id", id), ct).ConfigureAwait(false);
    }

    /// <summary>Opens a text that a function of the database gave out, for which there is no record.</summary>
    /// <param name="column">Its place as table.column.</param>
    public static async Task<string> OpenAsync(this DbContext db, string owner, string column, Guid row, string stored, CancellationToken ct) =>
        (await db.OwnerKeyAsync(owner, ct).ConfigureAwait(false)).Open(stored, $"{column}/{SealedShape.Row([row])}");

    /// <summary>Encrypts a text for a change that is written as one command (<c>ExecuteUpdateAsync</c>).</summary>
    /// <param name="record">The record as it was read.</param>
    /// <param name="field">The property that gets the text.</param>
    public static async Task<Sealed> SealAsync<T>(this DbContext db, T record, string owner, Expression<Func<T, Sealed?>> field, string text, CancellationToken ct)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(field);
        SealedShape shape = SealedShape.Of(db.Model.FindEntityType(typeof(T))!);
        string name = (field.Body as MemberExpression)?.Member.Name ?? throw new ArgumentException("Name one property.", nameof(field));
        SealedField f = shape.Fields.Single(x => x.Name == name);
        return Sealed.Close(text, await db.OwnerKeyAsync(owner, ct).ConfigureAwait(false), owner, f.Place(shape.Row(record)));
    }
}
