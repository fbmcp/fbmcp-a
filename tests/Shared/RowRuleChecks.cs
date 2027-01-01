// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Globalization;
using Npgsql;

namespace Fbmcp.Auth.Database.Tests;

/// <summary>
/// Asks the database itself, with the users' account and without any filter, as a forgotten filter or a planted query would.
/// No code of the service is between them.
/// </summary>
public sealed class RowRuleChecks(TestDatabase database)
{
    private const string Denied = PostgresErrorCodes.InsufficientPrivilege;

    /// <summary>The tables without row rules. The others all have them.</summary>
    public async Task<List<string>> CommonTablesAsync()
    {
        await using NpgsqlConnection db = await OpenAsync(TestDatabase.Owner);
        return await ListAsync(db,
            """
            SELECT c.relname::text FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition
              AND NOT (c.relrowsecurity AND EXISTS (SELECT FROM pg_policy p WHERE p.polrelid = c.oid)) ORDER BY c.relname COLLATE "C"
            """);
    }

    /// <summary>
    /// What <paramref name="one"/> can reach of <paramref name="other"/>, in every table with row rules. Both need a row in
    /// each, or the table is named too. Empty: nothing.
    /// </summary>
    /// <param name="owners">The column with the owner, for the tables where it is not <c>owner_id</c>.</param>
    public async Task<List<string>> FaultsAsync(string one, string other, IReadOnlyDictionary<string, string>? owners = null)
    {
        var faults = new List<string>();
        await using NpgsqlConnection all = await OpenAsync(TestDatabase.Owner), db = await OpenAsync(TestDatabase.User);
        List<string> tables = await ListAsync(all, "SELECT relname::text FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relrowsecurity ORDER BY relname");
        foreach (string t in tables)
        {
            string o = owners?.GetValueOrDefault(t) ?? "owner_id";
            async Task<bool> May(string right) => await ScalarAsync<bool>(db, $"SELECT has_table_privilege('{t}', '{right}')");
            foreach (string user in (string[])[one, other])
            {
                long there = await ScalarAsync<long>(all, $"SELECT count(*) FROM {t} WHERE {o} = '{user}'");
                if (there == 0)
                {
                    faults.Add($"{t}: {user} has no row, so nothing was checked");
                }
                await BecomeAsync(db, user);
                if (await May("SELECT") && (await ScalarAsync<long>(db, $"SELECT count(*) FROM {t}") != there
                                            || await ScalarAsync<long>(db, $"SELECT count(*) FROM {t} WHERE {o} IS DISTINCT FROM '{user}'") != 0))
                {
                    faults.Add($"{t}: {user} sees other rows than their own");
                }
                foreach (string change in (string[])["DELETE", "UPDATE"])
                {
                    string? column = change == "DELETE" ? "" : await ScalarAsync<string?>(db,
                        $"SELECT attname::text FROM pg_attribute WHERE attrelid = '{t}'::regclass AND attnum > 0 AND NOT attisdropped AND has_column_privilege('{t}', attname, 'UPDATE') LIMIT 1");
                    if (column is null || (change == "DELETE" && !await May("DELETE")))
                    {
                        continue;
                    }
                    await using NpgsqlTransaction tx = await db.BeginTransactionAsync();
                    try
                    {
                        long n = await RunAsync(db, change == "DELETE" ? $"DELETE FROM {t}" : $"UPDATE {t} SET \"{column}\" = \"{column}\"");
                        if (n > there)
                        {
                            faults.Add($"{t}: {user} can {change} the rows of others");
                        }
                    }
                    catch (PostgresException e) when (e.SqlState == PostgresErrorCodes.ForeignKeyViolation)
                    {
                        // Something of theirs still needs it.
                    }
                    await tx.RollbackAsync();
                }
            }
            await BecomeAsync(db, "");
            if (await May("SELECT") && await ScalarAsync<long>(db, $"SELECT count(*) FROM {t}") != 0)
            {
                faults.Add($"{t}: nobody sees rows");
            }
            await BecomeAsync(db, one);
            await RefusedAsync($"{t}: a row can be given away", $"UPDATE {t} SET {o} = '{other}'");
            await RefusedAsync($"{t}: its rules can be switched off", $"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY");
            string row = await ScalarAsync<string?>(all, $"SELECT to_jsonb(x)::text FROM {t} x WHERE {o} = '{other}' LIMIT 1") ?? "{}";
            await RefusedAsync($"{t}: a row can be added for another user",
                $"INSERT INTO {t} OVERRIDING SYSTEM VALUE SELECT * FROM jsonb_populate_record(NULL::{t}, '{row.Replace("'", "''", StringComparison.Ordinal)}')", PostgresErrorCodes.ForeignKeyViolation);
        }
        await RefusedAsync("the worker's account can be used", $"SET ROLE {TestDatabase.Worker}");
        await RefusedAsync("the tables' owner can be used", $"SET ROLE {TestDatabase.Owner}");
        await RefusedAsync("tables can be made", "CREATE TABLE another (id int)");
        await RefusedAsync("the rules can be passed by", $"SET LOCAL row_security = off; SELECT count(*) FROM {tables[0]}");
        return faults;

        async Task RefusedAsync(string fault, string sql, string? also = null)
        {
            await using NpgsqlTransaction tx = await db.BeginTransactionAsync();
            try
            {
                await RunAsync(db, sql);
                faults.Add(fault);
            }
            catch (PostgresException e) when (e.SqlState == Denied || e.SqlState == also)
            {
                // As it has to be.
            }
            catch (PostgresException e)
            {
                faults.Add($"{fault}? {e.SqlState} {e.MessageText}");
            }
            await tx.RollbackAsync();
        }
    }

    /// <summary>
    /// What <paramref name="helper"/> can reach who helps <paramref name="owner"/> and nobody else, and what anyone can who
    /// helps nobody, with the account of those who help. Empty: nothing that they may not.
    /// </summary>
    public async Task<List<string>> TeamFaultsAsync(string helper, string owner)
    {
        var faults = new List<string>();
        await using NpgsqlConnection all = await OpenAsync(TestDatabase.Owner), db = await OpenAsync(TestDatabase.Team);
        foreach (string t in await ListAsync(all, "SELECT relname::text FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') ORDER BY relname"))
        {
            if (await ScalarAsync<bool>(db, $"SELECT has_table_privilege('\"{t}\"', 'DELETE, TRUNCATE, REFERENCES, TRIGGER')"))
            {
                faults.Add($"{t}: rows can be removed");
            }
            if (!await ScalarAsync<bool>(db, $"SELECT has_any_column_privilege('\"{t}\"', 'SELECT')"))
            {
                if (await ScalarAsync<bool>(db, $"SELECT has_any_column_privilege('\"{t}\"', 'INSERT, UPDATE')"))
                {
                    faults.Add($"{t}: rows can be changed that cannot be read");
                }
                continue;
            }
            if (!await ScalarAsync<bool>(all, $"SELECT relrowsecurity FROM pg_class WHERE oid = '\"{t}\"'::regclass"))
            {
                faults.Add($"{t}: it has no row rules");
                continue;
            }
            if (await ScalarAsync<long>(all, $"SELECT count(*) FROM \"{t}\" WHERE owner_id <> '{owner}'") == 0)
            {
                faults.Add($"{t}: nobody else has a row, so nothing was checked");
            }
            foreach (string user in (string[])["", "user-of-nobody", owner])
            {
                await BecomeAsync(db, user);
                if (await ScalarAsync<long>(db, $"SELECT count(*) FROM \"{t}\"") != 0)
                {
                    faults.Add($"{t}: '{user}' helps nobody and sees rows");
                }
            }
            await BecomeAsync(db, helper);
            List<string> key = await ListAsync(all, $"SELECT a.attname::text FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey) WHERE i.indrelid = '\"{t}\"'::regclass AND i.indisprimary ORDER BY 1");
            string row = $"concat_ws('/', {string.Join(", ", key)})";
            List<string> seen = await ListAsync(db, $"SELECT {row} FROM \"{t}\""), theirs = await ListAsync(all, $"SELECT {row} FROM \"{t}\" WHERE owner_id = '{owner}'");
            if (seen.Count == 0)
            {
                faults.Add($"{t}: {helper} sees no row, so nothing was checked");
            }
            if (seen.Except(theirs).Any())
            {
                faults.Add($"{t}: {helper} sees rows of others than {owner}");
            }
        }
        return faults;
    }

    private async Task<NpgsqlConnection> OpenAsync(string account)
    {
        var db = new NpgsqlConnection(database.As(account));
        await db.OpenAsync();
        return db;
    }

    private static Task<int> BecomeAsync(NpgsqlConnection db, string user) => RunAsync(db,
        $"SELECT set_config('{RowRules.UserSetting}', '{user}', false), set_config('{RowRules.OwnersSetting}', '{user}', false)");

#pragma warning disable CA2100 // Written here and by the tests.
    private static async Task<int> RunAsync(NpgsqlConnection db, string sql)
    {
        await using var command = new NpgsqlCommand(sql, db);
        return await command.ExecuteNonQueryAsync();
    }

    private static async Task<T> ScalarAsync<T>(NpgsqlConnection db, string sql)
    {
        await using var command = new NpgsqlCommand(sql, db);
        object? value = await command.ExecuteScalarAsync();
        return value is null or DBNull ? default! : (T)Convert.ChangeType(value, Nullable.GetUnderlyingType(typeof(T)) ?? typeof(T), CultureInfo.InvariantCulture);
    }

    private static async Task<List<string>> ListAsync(NpgsqlConnection db, string sql)
    {
        await using var command = new NpgsqlCommand(sql, db);
        await using NpgsqlDataReader r = await command.ExecuteReaderAsync();
        var all = new List<string>();
        while (await r.ReadAsync())
        {
            all.Add(r.GetString(0));
        }
        return all;
    }
#pragma warning restore CA2100
}
