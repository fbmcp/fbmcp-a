// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth.Keys;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Configuration;
using Npgsql;

namespace Fbmcp.Auth.Database;

/// <summary>
/// The step before a new version starts: <c>migrate</c> as the only argument of the program. It uses the account that owns
/// the tables (<c>ConnectionStrings:Migrations</c>), which the running program neither has nor needs.
/// </summary>
public static class DatabaseSetup
{
    public static bool IsAsked(string[] args) => args is ["migrate"];

    /// <summary>Brings the tables up to date, encrypts what has to be, and sets the rules.</summary>
    /// <param name="beforeSealing">Runs before the first encryption of a column, while its texts are still readable.</param>
    public static async Task RunAsync<TContext>(
        IConfiguration config, RowRules rules, Action<DbContextOptionsBuilder, string> provider, Func<DbContextOptions<TContext>, TContext> create,
        Func<TContext, RowSealer, Task>? beforeSealing = null, CancellationToken ct = default)
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(create);
        string connection = Needed(config, "ConnectionStrings:Migrations");
        string user = Needed(config, "Database:UserAccount"), worker = Needed(config, "Database:WorkerAccount");
        string? team = rules.HasTeam ? Needed(config, "Database:TeamAccount") : null;
        var options = new DbContextOptionsBuilder<TContext>();
        provider(options, connection);
        await using TContext db = create(options.Options);
        // A migration may copy every stored row.
        db.Database.SetCommandTimeout(TimeSpan.Zero);
        await db.Database.MigrateAsync(ct).ConfigureAwait(false);
        if (db.Model.FindEntityType(typeof(OwnerKeyMark)) is not null)
        {
            await SealedSetup.RunAsync(db, KeyStoreOptions.Read(config), beforeSealing is null ? null : sealer => beforeSealing(db, sealer), Console.Out, ct).ConfigureAwait(false);
        }
        await SetRulesAsync(db.Database, rules, user, worker, team, ct).ConfigureAwait(false);
    }

    private static async Task SetRulesAsync(DatabaseFacade database, RowRules rules, string user, string worker, string? team, CancellationToken ct)
    {
        await using IDbContextTransaction tx = await database.BeginTransactionAsync(ct).ConfigureAwait(false);
        var connection = (NpgsqlConnection)database.GetDbConnection();
        await using (var tables = new NpgsqlCommand(
            """
            SELECT c.relname FROM pg_class c
            WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition
              AND lower(c.relname) NOT IN ('__efmigrationshistory', 'ef_migrations_history')
              AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.objid = c.oid AND d.classid = 'pg_class'::regclass AND d.deptype = 'e')
            """, connection))
        {
            HashSet<string> open = new(StringComparer.Ordinal);
            await using (NpgsqlDataReader r = await tables.ExecuteReaderAsync(ct).ConfigureAwait(false))
            {
                while (await r.ReadAsync(ct).ConfigureAwait(false))
                {
                    open.Add(r.GetString(0));
                }
            }
            open.SymmetricExceptWith(rules.Tables);
            if (open.Count > 0)
            {
                throw new InvalidOperationException("These tables have no rule, or a rule and no table: " + string.Join(", ", open.Order(StringComparer.Ordinal)));
            }
        }
        string mark = rules.Mark(user, worker, team);
#pragma warning disable CA2100 // Written in the code, with the accounts' names quoted.
        await using var set = new NpgsqlCommand(rules.Sql(user, worker, team) + $"COMMENT ON SCHEMA public IS '{mark}';", connection) { CommandTimeout = 0 };
#pragma warning restore CA2100
        await set.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
    }

    /// <summary>Throws unless the rules hold for the accounts the program uses.</summary>
    internal static async Task CheckAsync(string connection, string mark, CancellationToken ct)
    {
        await using var db = new NpgsqlConnection(connection);
        await db.OpenAsync(ct).ConfigureAwait(false);
        await using var command = new NpgsqlCommand(
            """
            SELECT (SELECT r.rolsuper OR r.rolbypassrls OR r.rolcreaterole FROM pg_roles r WHERE r.rolname = current_user),
                   EXISTS (SELECT FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND pg_has_role(current_user, c.relowner, 'MEMBER')),
                   EXISTS (SELECT FROM pg_auth_members m WHERE m.member = current_user::regrole),
                   obj_description('public'::regnamespace, 'pg_namespace')
            """, db);
        await using NpgsqlDataReader r = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
        await r.ReadAsync(ct).ConfigureAwait(false);
        string account = db.UserName ?? "";
        if (r.GetBoolean(0) || r.GetBoolean(1) || r.GetBoolean(2))
        {
            throw new InvalidOperationException($"The database account {account} may do more than the row rules allow: it is a superuser, owns tables or can become another account.");
        }
        if (await r.IsDBNullAsync(3, ct).ConfigureAwait(false) || r.GetString(3) != mark)
        {
            throw new InvalidOperationException("The database has not the row rules of this version. Run this program with the argument migrate first.");
        }
    }

    internal static string Needed(IConfiguration config, string name) =>
        config[name] is { Length: > 0 } value ? value : throw new InvalidOperationException($"{name} is not set.");
}
