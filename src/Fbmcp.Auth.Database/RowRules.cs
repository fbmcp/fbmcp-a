// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Fbmcp.Auth.Database;

/// <summary>What an account may do with a table.</summary>
[Flags]
public enum Rights
{
    None = 0,
    Read = 1,
    Add = 2,
    Change = 4,
    Remove = 8,
    All = Read | Add | Change | Remove,
}

/// <summary>
/// Who may do what in one database. Every table has to be named: one that is not stops the setup, so a new table is never
/// open by accident. The text is written in the code only, never by a user.
/// </summary>
public sealed class RowRules
{
    /// <summary>The setting of a connection that holds the user.</summary>
    public const string UserSetting = "fbmcp.user";

    /// <summary>The user of the connection; null, which equals nothing: none.</summary>
    public const string Me = $"NULLIF(current_setting('{UserSetting}', true), '')";

    /// <summary>The setting of a connection that holds all owners for whom the user acts, where records can have several owners.</summary>
    public const string OwnersSetting = "fbmcp.owners";

    private readonly SortedDictionary<string, Rule> _tables = new(StringComparer.Ordinal);
    private readonly SortedDictionary<string, FunctionRule> _functions = new(StringComparer.Ordinal);
    private readonly SortedDictionary<string, TeamRule> _team = new(StringComparer.Ordinal);

    private sealed record Rule(Rights User, Rights Worker, string? Owner, string? SharedRead, string? SharedChange, string[] Columns);

    private sealed record FunctionRule(bool User, bool Team);

    private sealed record TeamRule(string When, string[] Read, string[] Add, string AddWhen, string[] Change, string ChangeWhen);

    /// <summary>A table whose rows belong to users. A user gets only their own, and gives none to anyone else.</summary>
    /// <param name="owner">The column with the user's id.</param>
    /// <param name="sharedRead">When a user may read a row of someone else. SQL. A connection without a user never may.</param>
    /// <param name="sharedChange">When a user may change a row of someone else. SQL.</param>
    public RowRules Owned(
        string table, string owner = "owner_id", Rights user = Rights.All, Rights worker = Rights.All, string? sharedRead = null, string? sharedChange = null)
    {
        _tables.Add(table, new Rule(user, worker, owner, sharedRead, sharedChange, []));
        return this;
    }

    /// <summary>
    /// Records can belong to several people together. Such an owner has an id of its own, which is no user's. At each new
    /// connection the service learns for which owners the user acts, so what is taken from someone is gone at their next request.
    /// </summary>
    /// <param name="function">
    /// A function of the database that gets a user and returns these owners with commas between them, the user among them. The
    /// users' account may call it. Null: the program says so itself, with <see cref="DatabaseSession.ActsFor"/>.
    /// </param>
    public RowRules OwnersTogether(string? function = null)
    {
        Together = true;
        OwnersFunction = function;
        return this;
    }

    /// <summary>A table that belongs to the whole installation.</summary>
    /// <param name="columns">The only ones a user may change; none: all.</param>
    public RowRules Common(string table, Rights user, Rights worker = Rights.All, params string[] columns)
    {
        _tables.Add(table, new Rule(user, worker, null, null, null, columns));
        return this;
    }

    /// <summary>A function that runs with the rights of the tables' owner. Without this nobody else may call it.</summary>
    /// <param name="signature">Its name and the types of its arguments.</param>
    /// <param name="user">Users may call it, and not only the worker.</param>
    /// <param name="team">People who help an owner may call it. It has to check itself what they may see.</param>
    public RowRules Function(string signature, bool user = false, bool team = false)
    {
        _functions.Add(signature, new FunctionRule(user, team));
        return this;
    }

    /// <summary>
    /// What people may do who help an owner. They have an account of their own in the database, which gets the columns that
    /// are named here and no others. A table without this is closed to them.
    /// </summary>
    /// <param name="table">One whose rows have an owner.</param>
    /// <param name="when">Which rows they may read. SQL.</param>
    /// <param name="addWhen">Which rows they may add; null: those they may read.</param>
    /// <param name="changeWhen">How a row that they may read has to be after their change; null: still one they may read.</param>
    public RowRules Team(string table, string when, string[] read, string[]? add = null, string? addWhen = null, string[]? change = null, string? changeWhen = null)
    {
        if (!_tables.TryGetValue(table, out Rule? rule) || rule.Owner is null)
        {
            throw new ArgumentException($"{table} has to be a table with owners, named before.", nameof(table));
        }
        _team.Add(table, new TeamRule(when, read, add ?? [], addWhen ?? when, change ?? [], changeWhen ?? when));
        return this;
    }

    /// <summary>Whether a record can belong to several people.</summary>
    internal bool Together { get; private set; }

    internal string? OwnersFunction { get; private set; }

    /// <summary>Whether the database has an account for people who help an owner.</summary>
    internal bool HasTeam => _team.Count > 0;

    internal IEnumerable<string> Tables => _tables.Keys;

    /// <summary>Everything as one text of SQL. It takes back what was given before, so it can run again.</summary>
    /// <param name="team">The account of people who help an owner; null: this database has none.</param>
    internal string Sql(string user, string worker, string? team)
    {
        if (HasTeam != (team is not null))
        {
            throw new InvalidOperationException(HasTeam ? "The team's account is not named." : "This database has no rules for a team's account.");
        }
        var sql = new StringBuilder();
        string u = Name(user), w = Name(worker), all = team is null ? $"{u}, {w}" : $"{u}, {w}, {Name(team)}";
        sql.Append(CultureInfo.InvariantCulture, $"""
            DO $do$
            DECLARE x record;
            BEGIN
                FOR x IN SELECT p.polname, p.polrelid::regclass AS t FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid
                         WHERE c.relnamespace = 'public'::regnamespace LOOP
                    EXECUTE format('DROP POLICY %I ON %s', x.polname, x.t);
                END LOOP;
                FOR x IN SELECT p.oid::regprocedure AS f FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND p.proowner = current_user::regrole LOOP
                    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, {all}', x.f);
                END LOOP;
            END $do$;
            REVOKE ALL ON SCHEMA public FROM PUBLIC, {all};
            REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, {all};
            GRANT USAGE ON SCHEMA public TO {all};
            GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {u}, {w};

            """);
        foreach ((string table, Rule r) in _tables)
        {
            string t = "public." + Name(table);
            sql.Append(CultureInfo.InvariantCulture, $"REVOKE ALL ON {t} FROM PUBLIC, {all};\n");
            Grant(sql, t, w, r.Worker);
            Grant(sql, t, u, r.User & ~Rights.Change);
            // The columns that were given before stay given until they are named again.
            sql.Append(Columns(table, "true", $"REVOKE ALL (%s) ON {t} FROM PUBLIC, {all}"));
            if (r.User.HasFlag(Rights.Change))
            {
                string which = r.Owner is { } o ? $"attname <> {Text(o)}"
                    : r.Columns.Length > 0 ? $"attname IN ({string.Join(", ", r.Columns.Select(Text))})" : "true";
                sql.Append(Columns(table, which, $"GRANT UPDATE (%s) ON {t} TO {u}"));
            }
            if (r.Owner is null)
            {
                sql.Append(CultureInfo.InvariantCulture, $"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY;\n");
                continue;
            }
            string mine = Together ? $"{Name(r.Owner)} = ANY (string_to_array(current_setting('{OwnersSetting}', true), ','))" : $"{Name(r.Owner)} = {Me}";
            sql.Append(CultureInfo.InvariantCulture, $"""
                ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;
                CREATE POLICY worker ON {t} TO {w} USING (true) WITH CHECK (true);
                CREATE POLICY owner ON {t} TO {u} USING ({mine}) WITH CHECK ({mine});

                """);
            if (r.SharedRead is { } read)
            {
                sql.Append(CultureInfo.InvariantCulture, $"CREATE POLICY shared_read ON {t} FOR SELECT TO {u} USING ({Me} IS NOT NULL AND ({read}));\n");
            }
            if (r.SharedChange is { } change)
            {
                sql.Append(CultureInfo.InvariantCulture, $"CREATE POLICY shared_change ON {t} FOR UPDATE TO {u} USING ({Me} IS NOT NULL AND ({change})) WITH CHECK ({Me} IS NOT NULL AND ({change}));\n");
            }
        }
        foreach ((string table, TeamRule r) in _team)
        {
            Team(sql, "public." + Name(table), Name(team!), r);
        }
        foreach ((string function, FunctionRule r) in _functions)
        {
            sql.Append(CultureInfo.InvariantCulture, $"GRANT EXECUTE ON FUNCTION public.{function} TO {w}{(r.User ? ", " + u : "")}{(r.Team && team is not null ? ", " + Name(team) : "")};\n");
        }
        return sql.ToString();
    }

    private static void Team(StringBuilder sql, string table, string account, TeamRule r)
    {
        foreach ((string right, string[] columns) in new[] { ("SELECT", r.Read), ("INSERT", r.Add), ("UPDATE", r.Change) })
        {
            if (columns.Length > 0)
            {
                sql.Append(CultureInfo.InvariantCulture, $"GRANT {right} ({string.Join(", ", columns.Select(Name))}) ON {table} TO {account};\n");
            }
        }
        string Rows(string when) => $"({Me} IS NOT NULL AND ({when}))";
        sql.Append(CultureInfo.InvariantCulture, $"CREATE POLICY team_read ON {table} FOR SELECT TO {account} USING {Rows(r.When)};\n");
        if (r.Add.Length > 0)
        {
            sql.Append(CultureInfo.InvariantCulture, $"CREATE POLICY team_add ON {table} FOR INSERT TO {account} WITH CHECK {Rows(r.AddWhen)};\n");
        }
        if (r.Change.Length > 0)
        {
            sql.Append(CultureInfo.InvariantCulture, $"CREATE POLICY team_change ON {table} FOR UPDATE TO {account} USING {Rows(r.When)} WITH CHECK {Rows(r.ChangeWhen)};\n");
        }
    }

    /// <summary>What the setup leaves in the database, so that a program notices rules that are not its own.</summary>
    internal string Mark(string user, string worker, string? team) =>
        "fbmcp rules " + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Sql(user, worker, team))));

    private static void Grant(StringBuilder sql, string table, string account, Rights rights)
    {
        string[] given =
        [
            .. new[] { (Rights.Read, "SELECT"), (Rights.Add, "INSERT"), (Rights.Change, "UPDATE"), (Rights.Remove, "DELETE") }
                .Where(r => rights.HasFlag(r.Item1)).Select(r => r.Item2),
        ];
        if (given.Length > 0)
        {
            sql.Append(CultureInfo.InvariantCulture, $"GRANT {string.Join(", ", given)} ON {table} TO {account};\n");
        }
    }

    private static string Columns(string table, string which, string command) =>
        $"""
        DO $do$ BEGIN EXECUTE format({Text(command)}, (SELECT string_agg(quote_ident(attname), ', ' ORDER BY attnum) FROM pg_attribute
            WHERE attrelid = {Text("public." + Name(table))}::regclass AND attnum > 0 AND NOT attisdropped AND {which})); END $do$;

        """;

    internal static string Name(string name) => "\"" + name.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";

    private static string Text(string text) => "'" + text.Replace("'", "''", StringComparison.Ordinal) + "'";
}
