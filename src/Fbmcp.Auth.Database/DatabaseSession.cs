// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Data.Common;
using Fbmcp.Auth.Keys;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Fbmcp.Auth.Database;

/// <summary>
/// For whom one scope works in the database. Without a word it is the users' account for nobody, which sees no row that
/// belongs to someone. The worker's account sees all rows and has to be asked for by name, before the first use.
/// </summary>
/// <param name="rules">Null: every record has one owner, who is a user.</param>
public sealed class DatabaseSession(RowRules? rules = null)
{
    private readonly RowRules? _together = rules is { Together: true } ? rules : null;
    private bool _chosen;
    private bool _opened;

    public string? User { get; private set; }

    public bool IsWorker { get; private set; }

    /// <summary>
    /// The owners for whom the user acts, the user among them. Where records can have several owners, it is null until the
    /// database was used.
    /// </summary>
    public IReadOnlyList<string>? Owners { get; private set; }

    /// <summary>What was said with <see cref="ActsFor"/>.</summary>
    public IReadOnlyCollection<string> Together { get; private set; } = [];

    /// <summary>The rows of <paramref name="user"/> and no others.</summary>
    public void ActAs(string user)
    {
        ArgumentException.ThrowIfNullOrEmpty(user);
        if (IsWorker || (_opened && User != user) || (User is not null && User != user))
        {
            throw new InvalidOperationException("This scope already works in the database for someone else.");
        }
        User = user;
        Owners = _together is null ? [user] : null;
    }

    /// <summary>
    /// The owners for whom the user acts besides themselves, where only another service knows them. It has to be asked at each
    /// request. Before the first use of the database.
    /// </summary>
    public void ActsFor(IReadOnlyCollection<string> owners)
    {
        ArgumentNullException.ThrowIfNull(owners);
        if (_together is not { OwnersFunction: null } || User is null || _opened)
        {
            throw new InvalidOperationException("Who else is acted for is said once, after the user and before the database is used.");
        }
        // The list goes to the database with commas between the owners.
        if (owners.Any(o => o.Length == 0 || o.Contains(',', StringComparison.Ordinal)))
        {
            throw new ArgumentException("No owner has such an id.", nameof(owners));
        }
        Together = [.. owners];
    }

    /// <summary>All rows, for work that no user asked for or that crosses users.</summary>
    public void ActAsWorker()
    {
        if (!IsWorker && (_chosen || User is not null))
        {
            throw new InvalidOperationException("This scope already uses the users' account.");
        }
        IsWorker = true;
    }

    internal bool Choose()
    {
        _chosen = true;
        return IsWorker;
    }

    internal string Open()
    {
        _opened = true;
        return User ?? "";
    }

    /// <summary>The command that tells a connection for whom it works. Where there can be several owners, it returns them.</summary>
    internal void Tell(DbCommand command)
    {
        void Add(string value)
        {
            DbParameter p = command.CreateParameter();
            p.Value = value;
            command.Parameters.Add(p);
        }
        string user = Open();
        Add(user);
        string owners = "";
        if (_together?.OwnersFunction is { } function)
        {
            owners = $", set_config('{RowRules.OwnersSetting}', COALESCE(public.{RowRules.Name(function)}($1), ''), false)";
        }
        else if (_together is not null)
        {
            owners = $", set_config('{RowRules.OwnersSetting}', $2, false)";
            Add(user.Length == 0 ? "" : string.Join(',', Together.Prepend(user).Distinct(StringComparer.Ordinal)));
        }
        command.CommandText = $"SELECT set_config('{RowRules.UserSetting}', $1, false){owners}"; // nosemgrep: csharp.lang.security.sqli.csharp-sqli.csharp-sqli -- the names come from the rules in the code, the user and the owners are parameters
    }

    /// <summary>Takes the owners from the answer of <see cref="Tell"/>.</summary>
    internal void Told(DbDataReader answer)
    {
        if (_together is not null && User is not null)
        {
            Owners = answer.GetString(1).Split(',', StringSplitOptions.RemoveEmptyEntries);
        }
    }
}

/// <summary>
/// Tells PostgreSQL the user each time a connection leaves the pool. Going back to the pool forgets it. It also fetches the
/// user's key, because the rows that need it are read in code that cannot wait.
/// </summary>
/// <param name="keys">Null: no key is fetched ahead.</param>
/// <param name="team">The connection is the one of people who help an owner, which a scope of the worker never uses.</param>
internal sealed class SessionInterceptor(DatabaseSession session, OwnerKeys? keys, bool team = false) : DbConnectionInterceptor
{
    private bool TellsUser => !session.IsWorker || (team ? throw new InvalidOperationException("The worker does not use the team's account.") : false);

    public override void ConnectionOpened(DbConnection connection, ConnectionEndEventData eventData)
    {
        if (TellsUser)
        {
            using DbCommand command = Command(connection);
            using DbDataReader answer = command.ExecuteReader();
            if (!team && answer.Read())
            {
                session.Told(answer);
            }
        }
    }

    public override async Task ConnectionOpenedAsync(DbConnection connection, ConnectionEndEventData eventData, CancellationToken cancellationToken = default)
    {
        if (TellsUser)
        {
            await using DbCommand command = Command(connection);
            await using (DbDataReader answer = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false))
            {
                if (!team && await answer.ReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    session.Told(answer);
                }
            }
            foreach (string owner in keys is null ? [] : session.Owners ?? [])
            {
                await keys!.PrepareAsync(owner, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private DbCommand Command(DbConnection connection)
    {
        DbCommand command = connection.CreateCommand();
        if (team)
        {
            // Who helps an owner acts for nobody: the database knows at which houses they help.
            command.CommandText = $"SELECT set_config('{RowRules.UserSetting}', $1, false)";
            DbParameter user = command.CreateParameter();
            user.Value = session.Open();
            command.Parameters.Add(user);
        }
        else
        {
            session.Tell(command);
        }
        return command;
    }
}
