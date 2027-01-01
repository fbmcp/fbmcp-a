// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Claims;
using Fbmcp.Auth.Keys;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace Fbmcp.Auth.Database;

/// <summary>On an endpoint that works for no user or across users. It has to check its caller itself, or need a permission.</summary>
public sealed class WorksAcrossUsers;

public static class DatabaseServices
{
    /// <summary>
    /// The database with two accounts: <c>ConnectionStrings:Database</c> for users, <c>ConnectionStrings:Worker</c> for
    /// everything else.
    /// </summary>
    public static IServiceCollection AddFbmcpDatabase<TContext>(
        this IServiceCollection s, IConfiguration config, RowRules rules, Action<DbContextOptionsBuilder, string> provider)
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(provider);
        s.AddSingleton(rules);
        s.AddScoped(_ => new DatabaseSession(rules));
        // The settings are read at the first use, so the tests' settings count too.
        s.AddDbContext<TContext>((sp, o) =>
        {
            DatabaseSession session = sp.GetRequiredService<DatabaseSession>();
            provider(o, DatabaseSetup.Needed(config, session.Choose() ? "ConnectionStrings:Worker" : "ConnectionStrings:Database"));
            o.AddInterceptors(new SessionInterceptor(session, sp.GetService<OwnerKeys>()));
            if (sp.GetService<RowSealer>() is { } sealer)
            {
                o.UseSealing(sp, sealer);
            }
        });
        return s;
    }

    /// <summary>
    /// The same database for people who help an owner, with an account of their own: <c>ConnectionStrings:Team</c>. It gets
    /// only what <see cref="RowRules.Team"/> names, so <typeparamref name="TContext"/> has records with just those columns.
    /// </summary>
    public static IServiceCollection AddTeamDatabase<TContext>(this IServiceCollection s, IConfiguration config, Action<DbContextOptionsBuilder, string> provider)
        where TContext : DbContext, ITeamDatabase
    {
        ArgumentNullException.ThrowIfNull(provider);
        return s.AddDbContext<TContext>((sp, o) =>
        {
            provider(o, DatabaseSetup.Needed(config, "ConnectionStrings:Team"));
            o.AddInterceptors(new SessionInterceptor(sp.GetRequiredService<DatabaseSession>(), null, team: true));
            if (sp.GetService<RowSealer>() is { } sealer)
            {
                o.UseSealing(sp, sealer);
            }
        });
    }

    /// <summary>For a database with <see cref="Sealed"/> texts. The key service is set in the section <c>Keys</c>.</summary>
    public static IServiceCollection AddSealing(this IServiceCollection s, IConfiguration config)
    {
        s.TryAddSingleton(TimeProvider.System);
        s.AddSingleton(_ => KeyStoreOptions.Read(config));
        s.AddSingleton<KeyStore>();
        s.AddSingleton<OwnerKeys>();
        s.AddScoped<RowSealer>();
        s.AddExceptionHandler<KeysProblem>();
        return s;
    }

    /// <summary>Reads and writes the database's <see cref="Sealed"/> texts.</summary>
    /// <param name="services">Has the <see cref="OwnerKeys"/>.</param>
    public static TBuilder UseSealing<TBuilder>(this TBuilder options, IServiceProvider services, RowSealer sealer)
        where TBuilder : DbContextOptionsBuilder
    {
        ArgumentNullException.ThrowIfNull(options);
        options.UseApplicationServiceProvider(services).AddInterceptors(new SealOnSave(sealer), OpenOnRead.Instance);
        return options;
    }

    /// <summary>A scope for work that no user asked for or that crosses users.</summary>
    public static AsyncServiceScope CreateWorkerScope(this IServiceScopeFactory scopes)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        AsyncServiceScope scope = scopes.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<DatabaseSession>().ActAsWorker();
        return scope;
    }

    /// <summary>Marks endpoints that work for no user or across users.</summary>
    public static TBuilder WorksAcrossUsers<TBuilder>(this TBuilder builder)
        where TBuilder : IEndpointConventionBuilder => builder.WithMetadata(new WorksAcrossUsers());

    /// <summary>Checks who calls and what they may do, and tells the database for whom the request works.</summary>
    public static IApplicationBuilder UseAuthWithDatabase(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        // Before the sign-in, which may itself read the database.
        app.Use((http, next) =>
        {
            if (http.GetEndpoint()?.Metadata.GetMetadata<WorksAcrossUsers>() is not null)
            {
                http.RequestServices.GetRequiredService<DatabaseSession>().ActAsWorker();
            }
            return next(http);
        });
        app.UseAuthentication();
        app.UseAuthorization();
        return app.Use((http, next) =>
        {
            DatabaseSession session = http.RequestServices.GetRequiredService<DatabaseSession>();
            if (!session.IsWorker && http.User.FindFirstValue(AuthClaims.Subject) is { Length: > 0 } user)
            {
                session.ActAs(user);
            }
            return next(http);
        });
    }

    /// <summary>Stops the start when an account could pass by the row rules, or when the rules in the database are not this program's.</summary>
    public static async Task CheckDatabaseAsync(this WebApplication app, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        string users = DatabaseSetup.Needed(app.Configuration, "ConnectionStrings:Database"), worker = DatabaseSetup.Needed(app.Configuration, "ConnectionStrings:Worker");
        string u = new NpgsqlConnectionStringBuilder(users).Username ?? "", w = new NpgsqlConnectionStringBuilder(worker).Username ?? "";
        if (u == w)
        {
            throw new InvalidOperationException("ConnectionStrings:Database and ConnectionStrings:Worker use the same account.");
        }
        RowRules rules = app.Services.GetRequiredService<RowRules>();
        string? team = rules.HasTeam ? DatabaseSetup.Needed(app.Configuration, "ConnectionStrings:Team") : null;
        string? t = team is null ? null : new NpgsqlConnectionStringBuilder(team).Username ?? "";
        if (t == u || t == w)
        {
            throw new InvalidOperationException("ConnectionStrings:Team uses the same account as another one.");
        }
        string mark = rules.Mark(u, w, t);
        await DatabaseSetup.CheckAsync(users, mark, ct).ConfigureAwait(false);
        await DatabaseSetup.CheckAsync(worker, mark, ct).ConfigureAwait(false);
        if (team is not null)
        {
            await DatabaseSetup.CheckAsync(team, mark, ct).ConfigureAwait(false);
        }
    }

    /// <summary>Stops the start when a column that has to be encrypted would take readable text.</summary>
    public static async Task CheckSealingAsync<TContext>(this WebApplication app, CancellationToken ct = default)
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(app);
        await using AsyncServiceScope scope = app.Services.GetRequiredService<IServiceScopeFactory>().CreateWorkerScope();
        _ = scope.ServiceProvider.GetRequiredService<KeyStoreOptions>();
        List<string> missing = await SealedSetup.MissingAsync(scope.ServiceProvider.GetRequiredService<TContext>(), ct).ConfigureAwait(false);
        if (missing.Count > 0)
        {
            throw new InvalidOperationException($"These columns are not encrypted: {string.Join(", ", missing)}. Run this program with the argument migrate first.");
        }
    }
}
