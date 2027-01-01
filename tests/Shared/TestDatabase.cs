// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Npgsql;

namespace Fbmcp.Auth.Database.Tests;

/// <summary>
/// A throwaway database with the accounts of an installation, so that the row rules hold in the tests too. The server
/// is reached as its superuser, whom no rule stops: only this class uses that account.
/// </summary>
public sealed class TestDatabase(string server, string prefix)
{
    public const string Owner = "fbmcp_test_owner";
    public const string User = "fbmcp_test_user";
    public const string Worker = "fbmcp_test_worker";
    public const string Team = "fbmcp_test_team";
    private const string Password = "test-only";

    private readonly string _name = prefix + Guid.NewGuid().ToString("N")[..12];

    /// <summary>What the setup step gets, and what the program gets.</summary>
    public IReadOnlyDictionary<string, string?> Settings => new Dictionary<string, string?>
    {
        ["ConnectionStrings:Migrations"] = As(Owner),
        ["ConnectionStrings:Database"] = As(User),
        ["ConnectionStrings:Worker"] = As(Worker),
        ["ConnectionStrings:Team"] = As(Team),
        ["Database:UserAccount"] = User,
        ["Database:WorkerAccount"] = Worker,
        ["Database:TeamAccount"] = Team,
    };

    public string As(string account) =>
        new NpgsqlConnectionStringBuilder(server)
        {
            Database = _name,
            Username = account,
            Password = Password,
            // No more than the houses' service gets in an installation, so that the tests show when they do not suffice.
            MaxPoolSize = account == Worker ? 20 : account == Team ? 10 : 40,
        }.ConnectionString;

    public async Task CreateAsync()
    {
        await SqlAsync("postgres", $"""
            DO $$
            DECLARE a text;
            BEGIN
                -- Tests start side by side, and the accounts belong to the whole server.
                PERFORM pg_advisory_xact_lock(7243900);
                FOREACH a IN ARRAY ARRAY['{Owner}', '{User}', '{Worker}', '{Team}'] LOOP
                    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = a) THEN
                        EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', a, '{Password}');
                    END IF;
                END LOOP;
            END $$
            """);
        await SqlAsync("postgres", $"CREATE DATABASE {_name} OWNER {Owner}");
        await SqlAsync(_name, $"""
            ALTER SCHEMA public OWNER TO {Owner};
            REVOKE ALL ON DATABASE {_name} FROM PUBLIC;
            GRANT CONNECT ON DATABASE {_name} TO {User}, {Worker}, {Team};
            """);
    }

    public async Task DropAsync()
    {
        NpgsqlConnection.ClearAllPools();
        await SqlAsync("postgres", $"DROP DATABASE IF EXISTS {_name} WITH (FORCE)");
    }

    /// <summary>The database's own files that have this text in them, as somebody with a copy of the disk would find it.</summary>
    public async Task<List<string>> FilesWithAsync(string text)
    {
        await using var db = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(server) { Database = _name, Pooling = false }.ConnectionString);
        await db.OpenAsync();
        await using (var write = new NpgsqlCommand("CHECKPOINT", db))
        {
            await write.ExecuteNonQueryAsync();
        }
        await using var command = new NpgsqlCommand(
            """
            SELECT coalesce((SELECT relname FROM pg_class WHERE pg_relation_filenode(oid)::text = split_part(name, '.', 1)), 'no table') || ' ' || name
            FROM (SELECT 'base/' || oid || '/' AS dir FROM pg_database WHERE datname = current_database()) d, pg_ls_dir(dir) AS name
            WHERE position(convert_to($1, 'UTF8') IN pg_read_binary_file(dir || name, 0, 1000000000, true)) > 0
            """, db);
        command.Parameters.Add(new NpgsqlParameter { Value = text });
        await using NpgsqlDataReader r = await command.ExecuteReaderAsync();
        var files = new List<string>();
        while (await r.ReadAsync())
        {
            files.Add(r.GetString(0));
        }
        return files;
    }

    private async Task SqlAsync(string database, string sql)
    {
        await using var db = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(server) { Database = database, Pooling = false }.ConnectionString);
        await db.OpenAsync();
#pragma warning disable CA2100 // Written here.
        await using var command = new NpgsqlCommand(sql, db);
#pragma warning restore CA2100
        await command.ExecuteNonQueryAsync();
    }
}
