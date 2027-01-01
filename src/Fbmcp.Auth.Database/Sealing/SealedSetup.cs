// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Data.Common;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Fbmcp.Auth.Keys;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Storage;
using Npgsql;
using NpgsqlTypes;

namespace Fbmcp.Auth.Database;

/// <summary>
/// The part of the setup that encrypts. Every <see cref="Sealed"/> column gets a rule that refuses readable text. While a
/// column has no such rule, what is in it is readable, and is encrypted here: all of it or nothing.
/// </summary>
internal static class SealedSetup
{
    private const int Batch = 1000;
    private const string Clean = "encrypted; no readable rest";

    private sealed record Table(string Name, IReadOnlyList<Column> Columns, IReadOnlyList<string> Key);

    private sealed record Column(string Name, string Place, string Rule);

    private static List<Table> Tables(IModel model) =>
        [.. model.GetEntityTypes().Where(t => SealedShape.Of(t).Fields.Count > 0).Select(t => new Table(
            t.GetTableName()!,
            [.. SealedShape.Of(t).Fields.Select(f => (Field: f, Name: t.FindProperty(f.Name)!.GetColumnName())).Select(f => new Column(f.Name, f.Field.Column, $"ck_{t.GetTableName()}_{f.Name}_encrypted"))],
            [.. t.FindPrimaryKey()!.Properties.Select(p => p.GetColumnName())]))];

    /// <summary>The columns without the rule, as table.column.</summary>
    public static async Task<List<string>> MissingAsync(DbContext db, CancellationToken ct)
    {
        Dictionary<string, string?> rules = await RulesAsync(db, ct).ConfigureAwait(false);
        return [.. Tables(db.Model).SelectMany(t => t.Columns).Where(c => !rules.ContainsKey(c.Rule)).Select(c => c.Place)];
    }

    /// <param name="before">Runs first in the same transaction, while the texts are still readable.</param>
    public static async Task RunAsync(DbContext db, KeyStoreOptions options, Func<RowSealer, Task>? before, TextWriter say, CancellationToken ct)
    {
        List<Table> tables = Tables(db.Model);
        using var store = new KeyStore(options, TimeProvider.System);
        await CheckKeysAsync(db, store, say, ct).ConfigureAwait(false);
        Dictionary<string, string?> rules = await RulesAsync(db, ct).ConfigureAwait(false);
        List<Table> open = [.. tables.Select(t => t with { Columns = [.. t.Columns.Where(c => !rules.ContainsKey(c.Rule))] }).Where(t => t.Columns.Count > 0)];
        if (open.Count > 0)
        {
            await using IDbContextTransaction tx = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);
            // A program of the version before may still be running.
            await ExecuteAsync(db, $"LOCK TABLE {string.Join(", ", open.Select(t => RowRules.Name(t.Name)))} IN ACCESS EXCLUSIVE MODE", ct).ConfigureAwait(false);
            using var keys = new OwnerKeys(store, TimeProvider.System);
            var sealer = new RowSealer(keys, new DatabaseSession());
            if (before is not null)
            {
                await before(sealer).ConfigureAwait(false);
            }
            var written = new Sum();
            foreach (Table t in open)
            {
                await SealAsync(db, t, sealer, written, ct).ConfigureAwait(false);
            }
            // Everything is read back from the database, with keys asked anew, before the readable texts are given up.
            var read = new Sum();
            using (var again = new OwnerKeys(store, TimeProvider.System))
            {
                foreach (Table t in open)
                {
                    await RowsAsync(db, t, async rows =>
                    {
                        foreach (Row r in rows)
                        {
                            for (int i = 0; i < t.Columns.Count; i++)
                            {
                                if (r.Values[i] is { } stored)
                                {
                                    string place = $"{t.Columns[i].Place}/{r.Key}";
                                    OwnerKey key = await again.FindAsync(r.Owner, ct).ConfigureAwait(false) ?? throw new CryptographicException("The key service did not keep a key.");
                                    read.Add(place, key.Open(stored, place));
                                }
                            }
                        }
                    }, ct).ConfigureAwait(false);
                }
            }
            if (!read.Same(written))
            {
                throw new CryptographicException("What was encrypted does not read back the same. Nothing was changed.");
            }
            foreach (Table t in open)
            {
                foreach (Column c in t.Columns)
                {
                    await ExecuteAsync(db, $"ALTER TABLE {RowRules.Name(t.Name)} ADD CONSTRAINT {RowRules.Name(c.Rule)} CHECK ({RowRules.Name(c.Name)} LIKE '{OwnerKey.Prefix}%')", ct).ConfigureAwait(false);
                }
            }
            await tx.CommitAsync(ct).ConfigureAwait(false);
            await say.WriteLineAsync($"Encrypted {written.Count} texts and read them back.").ConfigureAwait(false);
            rules = await RulesAsync(db, ct).ConfigureAwait(false);
        }
        // The replaced rows and the statistics still hold readable text until the table is written anew. Outside a transaction.
        List<Table> dirty = [.. tables.Where(t => t.Columns.Any(c => rules[c.Rule] != Clean))];
        if (dirty.Count > 0)
        {
            await OlderTransactionsAsync(db, say, ct).ConfigureAwait(false);
        }
        foreach (Table t in dirty)
        {
            await ExecuteAsync(db, $"VACUUM (FULL, ANALYZE) {RowRules.Name(t.Name)}", ct).ConfigureAwait(false);
        }
        if (dirty.Count > 0)
        {
            await OlderTransactionsAsync(db, say, ct).ConfigureAwait(false);
            await ExecuteAsync(db, "VACUUM FULL pg_catalog.pg_statistic", ct).ConfigureAwait(false);
        }
        foreach (Table t in dirty)
        {
            foreach (Column c in t.Columns)
            {
                await ExecuteAsync(db, $"COMMENT ON CONSTRAINT {RowRules.Name(c.Rule)} ON {RowRules.Name(t.Name)} IS '{Clean}'", ct).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Waits for the transactions that began before now. While one is open, writing a table anew keeps the replaced rows,
    /// because that transaction could still read them. One that has changed something counts in every database of the server.
    /// </summary>
    private static async Task OlderTransactionsAsync(DbContext db, TextWriter say, CancellationToken ct)
    {
        await db.Database.OpenConnectionAsync(ct).ConfigureAwait(false);
        try
        {
            await using DbCommand now = Command(db, "SELECT pg_current_xact_id()::text");
            string mark = (string)(await now.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
            await using DbCommand older = Command(db,
                """
                SELECT count(*) FROM pg_stat_activity
                WHERE pid <> pg_backend_pid()
                  AND (age(backend_xid) > age(@mark::xid8::xid) OR datname = current_database() AND age(backend_xmin) > age(@mark::xid8::xid))
                """);
            older.Parameters.Add(new NpgsqlParameter("mark", mark));
            var waited = Stopwatch.StartNew();
            for (bool said = false; (long)(await older.ExecuteScalarAsync(ct).ConfigureAwait(false))! > 0;)
            {
                if (waited.Elapsed > TimeSpan.FromMinutes(10))
                {
                    throw new TimeoutException("Everything is encrypted, but readable copies are still on the disk: another program keeps a transaction open. Stop it and start this again.");
                }
                if (!said && waited.Elapsed > TimeSpan.FromSeconds(5))
                {
                    said = true;
                    await say.WriteLineAsync("Waiting for the open transactions of other programs, so that no readable copy stays.").ConfigureAwait(false);
                }
                await Task.Delay(200, ct).ConfigureAwait(false);
            }
        }
        finally
        {
            await db.Database.CloseConnectionAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Notices a key service that is empty, or that was brought back from a backup of another one, before anything is
    /// changed. Single keys that are missing are told and stop nobody else.
    /// </summary>
    private static async Task CheckKeysAsync(DbContext db, KeyStore store, TextWriter say, CancellationToken ct)
    {
        List<OwnerKeyMark> newest = await db.Set<OwnerKeyMark>().AsNoTracking().OrderByDescending(k => EF.Property<DateTime>(k, "CreatedAt")).Take(200).ToListAsync(ct).ConfigureAwait(false);
        using var keys = new OwnerKeys(store, TimeProvider.System);
        int bad = 0;
        await Parallel.ForEachAsync(newest, new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct }, async (k, stop) =>
        {
            // A database that was brought back can still name people who left since. Their keys were destroyed on purpose.
            if ((await keys.FindAsync(k.OwnerId, stop).ConfigureAwait(false))?.Mark != k.Mark && !await store.IsDestroyedAsync(OwnerKeys.Name(k.OwnerId), stop).ConfigureAwait(false))
            {
                Interlocked.Increment(ref bad);
            }
        }).ConfigureAwait(false);
        if (bad > 0 && bad == newest.Count)
        {
            throw new CryptographicException("The key service does not have the keys of this database. Bring its newest backup back first.");
        }
        if (bad > 0)
        {
            await say.WriteLineAsync($"WARNING: the key service lacks the keys of {bad} of the newest {newest.Count} owners. What is encrypted for them does not open.").ConfigureAwait(false);
        }
    }

    private static Task SealAsync(DbContext db, Table t, RowSealer sealer, Sum written, CancellationToken ct) =>
        RowsAsync(db, t, rows => WriteAsync(db, t, rows, async (text, place, owner) =>
        {
            written.Add(place, text);
            return (await sealer.KeyAsync(db, owner, ct).ConfigureAwait(false)).Seal(text, place);
        }, ct), ct);

    /// <summary>Writes each text of some rows anew.</summary>
    /// <param name="change">Gets what is stored, its place, and the owner that the row has now.</param>
    private static async Task WriteAsync(DbContext db, Table t, List<Row> rows, Func<string, string, string, Task<string>> change, CancellationToken ct)
    {
        string set = string.Join(", ", t.Columns.Select((c, i) => $"{RowRules.Name(c.Name)} = v.c{i}"));
        string values = string.Join(", ", t.Columns.Select((_, i) => $"@c{i}")), names = string.Join(", ", t.Columns.Select((_, i) => $"c{i}"));
        string sql = $"UPDATE {RowRules.Name(t.Name)} t SET {set} FROM unnest(@at, {values}) AS v(at, {names}) WHERE t.ctid = v.at::tid";
        var sealed_ = new string?[t.Columns.Count][];
        for (int i = 0; i < t.Columns.Count; i++)
        {
            sealed_[i] = new string?[rows.Count];
            for (int n = 0; n < rows.Count; n++)
            {
                sealed_[i][n] = rows[n].Values[i] is { } text ? await change(text, $"{t.Columns[i].Place}/{rows[n].Key}", rows[n].Owner).ConfigureAwait(false) : null;
            }
        }
        await using DbCommand update = Command(db, sql);
        update.Parameters.Add(new NpgsqlParameter("at", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = rows.Select(r => r.At).ToArray() });
        for (int i = 0; i < t.Columns.Count; i++)
        {
            update.Parameters.Add(new NpgsqlParameter($"c{i}", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = sealed_[i] });
        }
        int changed = await update.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        if (changed != rows.Count)
        {
            throw new InvalidOperationException($"{changed} of {rows.Count} rows of {t.Name} were encrypted.");
        }
    }

    /// <summary>See <see cref="SealingQueries.GiveTextsAsync{TId}"/>.</summary>
    public static async Task GiveAsync(DbContext db, OwnerKey from, OwnerKey to, string owner, IReadOnlyDictionary<Type, string> where, NpgsqlParameter id, CancellationToken ct)
    {
        foreach ((Type type, string condition) in where)
        {
            Table t = Tables(db.Model).Single(x => x.Name == db.Model.FindEntityType(type)!.GetTableName());
            await using DbCommand select = Command(db, $"{Select(t)} AND ({condition})");
            select.Parameters.Add(id.Clone());
            List<Row> rows;
            await using (DbDataReader r = await select.ExecuteReaderAsync(ct).ConfigureAwait(false))
            {
                rows = await ReadAsync(r, t, ct).ConfigureAwait(false);
            }
            if (rows.Exists(r => r.Owner != owner))
            {
                throw new InvalidOperationException($"A row of {t.Name} has not got its new owner yet.");
            }
            foreach (Row[] some in rows.Chunk(Batch))
            {
                await WriteAsync(db, t, [.. some], (stored, place, _) => Task.FromResult(to.Seal(from.Open(stored, place), place)), ct).ConfigureAwait(false);
            }
        }
    }

    private static string Select(Table t)
    {
        string columns = string.Join(", ", t.Columns.Select(c => RowRules.Name(c.Name))), key = string.Join(", ", t.Key.Select(RowRules.Name));
        return $"SELECT ctid::text, owner_id, {columns}, {key} FROM {RowRules.Name(t.Name)} WHERE num_nonnulls({columns}) > 0";
    }

    private static async Task<List<Row>> ReadAsync(DbDataReader r, Table t, CancellationToken ct)
    {
        var rows = new List<Row>();
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            string?[] values = [.. Enumerable.Range(2, t.Columns.Count).Select(i => r.IsDBNull(i) ? null : r.GetString(i))];
            string row = SealedShape.Row(Enumerable.Range(2 + t.Columns.Count, t.Key.Count).Select(r.GetValue));
            rows.Add(new Row(r.GetString(0), r.GetString(1), row, values));
        }
        return rows;
    }

    private sealed record Row(string At, string Owner, string Key, string?[] Values);

    /// <summary>All rows with something in one of the columns, as they were when this began.</summary>
    private static async Task RowsAsync(DbContext db, Table t, Func<List<Row>, Task> use, CancellationToken ct)
    {
        await ExecuteAsync(db, $"DECLARE rows NO SCROLL CURSOR FOR {Select(t)}", ct).ConfigureAwait(false);
        while (true)
        {
            List<Row> rows;
            await using (DbCommand fetch = Command(db, $"FETCH {Batch} FROM rows"))
            await using (DbDataReader r = await fetch.ExecuteReaderAsync(ct).ConfigureAwait(false))
            {
                rows = await ReadAsync(r, t, ct).ConfigureAwait(false);
            }
            if (rows.Count == 0)
            {
                break;
            }
            await use(rows).ConfigureAwait(false);
        }
        await ExecuteAsync(db, "CLOSE rows", ct).ConfigureAwait(false);
    }

    /// <summary>The rules that are there, and what is said about them.</summary>
    private static async Task<Dictionary<string, string?>> RulesAsync(DbContext db, CancellationToken ct)
    {
        await db.Database.OpenConnectionAsync(ct).ConfigureAwait(false);
        try
        {
            await using DbCommand command = Command(db, """
                SELECT conname::text, obj_description(oid, 'pg_constraint') FROM pg_constraint
                WHERE connamespace = 'public'::regnamespace AND contype = 'c' AND convalidated AND conname LIKE '%\_encrypted'
                """);
            await using DbDataReader r = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
            var rules = new Dictionary<string, string?>(StringComparer.Ordinal);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                rules.Add(r.GetString(0), await r.IsDBNullAsync(1, ct).ConfigureAwait(false) ? null : r.GetString(1));
            }
            return rules;
        }
        finally
        {
            await db.Database.CloseConnectionAsync().ConfigureAwait(false);
        }
    }

    private static DbCommand Command(DbContext db, string sql)
    {
        DbCommand c = db.Database.GetDbConnection().CreateCommand();
#pragma warning disable CA2100 // The names come from the program's own model.
        c.CommandText = sql; // nosemgrep: csharp.lang.security.sqli.csharp-sqli.csharp-sqli -- the names come from the model, the values are parameters
#pragma warning restore CA2100
        c.Transaction = db.Database.CurrentTransaction?.GetDbTransaction();
        c.CommandTimeout = 0;
        return c;
    }

    private static async Task ExecuteAsync(DbContext db, string sql, CancellationToken ct)
    {
        await db.Database.OpenConnectionAsync(ct).ConfigureAwait(false);
        try
        {
            await using DbCommand c = Command(db, sql);
            await c.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            await db.Database.CloseConnectionAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Tells whether two readings, in any order, had the same texts at the same places.</summary>
    private sealed class Sum
    {
        private readonly byte[] _all = new byte[32];

        public long Count { get; private set; }

        public void Add(string place, string text)
        {
            byte[] one = SHA256.HashData(Encoding.UTF8.GetBytes($"{place}\n{text}"));
            for (int i = 0; i < one.Length; i++)
            {
                _all[i] ^= one[i];
            }
            Count++;
        }

        public bool Same(Sum other) => Count == other.Count && _all.AsSpan().SequenceEqual(other._all);
    }
}
