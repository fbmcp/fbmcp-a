// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Linq.Expressions;
using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;

namespace Fbmcp.Auth.Database;

/// <summary>One row of what a service keeps about a user. A service sends them one after the other, each on a line of its own.</summary>
/// <param name="Part">The heading it belongs to, such as Bookings. All rows of a part follow each other.</param>
public sealed record OwnRow(string Part, JsonObject Row);

/// <summary>Takes the rows while they are read, so that no service holds all of them at once.</summary>
public sealed class OwnRows(Stream to, CancellationToken ct)
{
    private static readonly byte[] LineEnd = "\n"u8.ToArray();

    public CancellationToken Stop => ct;

    public async Task AddAsync(string part, JsonObject row)
    {
        await JsonSerializer.SerializeAsync(to, new OwnRow(part, row), JsonSerializerOptions.Web, ct).ConfigureAwait(false);
        await to.WriteAsync(LineEnd, ct).ConfigureAwait(false);
    }
}

/// <summary>
/// What of a database goes into the copy that users can get of everything about them. Every table is either in it or left out
/// for a reason, so a new one cannot be forgotten: <see cref="Undecided"/> names it.
/// </summary>
public sealed class OwnData<TContext>
    where TContext : DbContext
{
    private readonly record struct Part(string Title, string Owner, string[] Without, Func<Part, TContext, IReadOnlyList<string>, OwnRows, Names, Task> WriteAsync);

    private sealed record Named(string Property, string Title, Func<TContext, CancellationToken, Task<Dictionary<string, string>>> ReadAsync);

    private sealed class Names : Dictionary<string, (string Title, Dictionary<string, string> Texts)>
    {
        /// <summary>The columns with the number of a person, and what is written instead.</summary>
        public Dictionary<string, Func<string, string>> People { get; } = new(StringComparer.Ordinal);
    }

    private static readonly MethodInfo Writer = typeof(OwnData<TContext>).GetMethod(nameof(WriteTableAsync), BindingFlags.Static | BindingFlags.NonPublic)!;
    private readonly Dictionary<Type, Part> _parts = [];
    private readonly Dictionary<Type, string> _left = [];
    private readonly List<Named> _names = [];
    private string[] _people = [];
    private Func<TContext, CancellationToken, Task<Dictionary<string, string>>>? _readPeople;

    /// <summary>The user's rows of a table.</summary>
    /// <param name="without">Columns that are about how the program works and say nothing about the user.</param>
    public OwnData<TContext> Table<T>(string title, string[]? without = null, string owner = SealedShape.OwnerProperty)
        where T : class
    {
        _parts.Add(typeof(T), new Part(title, owner, without ?? [], Writer.MakeGenericMethod(typeof(T)).CreateDelegate<Func<Part, TContext, IReadOnlyList<string>, OwnRows, Names, Task>>()));
        return this;
    }

    /// <param name="why">Why the table says nothing about a user that they could ask for.</param>
    public OwnData<TContext> Without<T>(string why)
        where T : class
    {
        _left.Add(typeof(T), why);
        return this;
    }

    /// <summary>Writes a name beside each id in the column <paramref name="property"/>, so that people can read the rows.</summary>
    public OwnData<TContext> Name(string property, string title, Func<TContext, CancellationToken, Task<Dictionary<string, string>>> names)
    {
        _names.Add(new Named(property, title, names));
        return this;
    }

    /// <summary>
    /// Columns that hold the number of a person. It is that person's own and not for the one who gets the copy, so what they
    /// know the person by is written instead.
    /// </summary>
    public OwnData<TContext> People(string[] properties, Func<TContext, CancellationToken, Task<Dictionary<string, string>>> names)
    {
        (_people, _readPeople) = (properties, names);
        return this;
    }

    /// <summary>The tables about which nothing was decided, and the columns to leave out that do not exist.</summary>
    public IReadOnlyList<string> Undecided(IModel model)
    {
        ArgumentNullException.ThrowIfNull(model);
        return [.. model.GetEntityTypes().Select(t => t.ClrType).Where(t => !_parts.ContainsKey(t) && !_left.ContainsKey(t) && t != typeof(OwnerKeyMark)).Select(t => t.Name),
            .. _parts.SelectMany(p => p.Value.Without.Append(p.Value.Owner).Where(c => model.FindEntityType(p.Key)?.FindProperty(c) is null).Select(c => $"{p.Key.Name}.{c}"))];
    }

    /// <param name="db">Works for the user, so the database gives out no row of anybody else.</param>
    /// <param name="owners">For whom the user acts: themselves, and the owners they are one of.</param>
    public async Task WriteAsync(TContext db, IReadOnlyList<string> owners, OwnRows to)
    {
        ArgumentNullException.ThrowIfNull(to);
        var names = new Names();
        foreach (Named n in _names)
        {
            names[n.Property] = (n.Title, await n.ReadAsync(db, to.Stop).ConfigureAwait(false));
        }
        if (_readPeople is not null)
        {
            Dictionary<string, string> known = await _readPeople(db, to.Stop).ConfigureAwait(false);
            foreach (string property in _people)
            {
                names.People[property] = id => owners.Contains(id) ? "You" : known.GetValueOrDefault(id, "Somebody else");
            }
        }
        foreach (Part part in _parts.Values)
        {
            await part.WriteAsync(part, db, owners, to, names).ConfigureAwait(false);
        }
    }

    private static async Task WriteTableAsync<T>(Part part, TContext db, IReadOnlyList<string> owners, OwnRows to, Names names)
        where T : class
    {
        IEntityType type = db.Model.FindEntityType(typeof(T))!;
        IProperty[] columns = [.. type.GetProperties().Where(p => p.Name != part.Owner && !part.Without.Contains(p.Name, StringComparer.Ordinal))];
        // Some rows of others may be read too, such as a board that is shared.
        IQueryable<T> rows = db.Set<T>().AsNoTracking().Where(e => owners.Contains(EF.Property<string>(e, part.Owner)));
        ParameterExpression row = Expression.Parameter(typeof(T));
        foreach (IProperty key in type.FindPrimaryKey()!.Properties.Where(p => p.PropertyInfo is not null))
        {
            rows = rows is IOrderedQueryable<T> o && key != type.FindPrimaryKey()!.Properties[0] ? o.ThenBy(By(key)) : rows.OrderBy(By(key));
        }
        await foreach (T one in rows.AsAsyncEnumerable().WithCancellation(to.Stop).ConfigureAwait(false))
        {
            var said = new JsonObject();
            foreach (IProperty c in columns.Where(c => c.PropertyInfo is not null))
            {
                object? value = c.PropertyInfo!.GetValue(one);
                said[JsonNamingPolicy.CamelCase.ConvertName(c.Name)] = value is string id && names.People.TryGetValue(c.Name, out Func<string, string>? person) ? person(id) : ValueOf(value, c);
                if (value is not null && names.TryGetValue(c.Name, out (string Title, Dictionary<string, string> Texts) known) && known.Texts.TryGetValue(value.ToString()!, out string? text))
                {
                    said[known.Title] = text;
                }
            }
            await to.AddAsync(part.Title, said).ConfigureAwait(false);
        }

        Expression<Func<T, object>> By(IProperty key) => Expression.Lambda<Func<T, object>>(Expression.Convert(Expression.Property(row, key.PropertyInfo!), typeof(object)), row);
    }

    private static JsonNode? ValueOf(object? value, IProperty column) => value switch
    {
        null => null,
        Sealed s => s.Text,
        string json when column.GetColumnType() == "jsonb" => JsonNode.Parse(json),
        Enum e => e.ToString(),
        DateTimeOffset t => t.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
        _ => JsonSerializer.SerializeToNode(value, JsonSerializerOptions.Web),
    };
}

public static class OwnDataEndpoints
{
    /// <summary>The name of the call, for the list of who may make which.</summary>
    public const string Call = "getOwnData", Path = "/own-data", ContentType = "application/x-ndjson";

    /// <summary>
    /// Everything that the service keeps about the signed-in user. It is a POST, because only calls that are no reading ask
    /// whether the second step was not long ago.
    /// </summary>
    /// <param name="more">Writes what is not in the user's own rows.</param>
    public static RouteHandlerBuilder MapOwnData<TContext>(
        this IEndpointRouteBuilder api, OwnData<TContext> data, Func<IServiceProvider, string, OwnRows, Task>? more = null)
        where TContext : DbContext =>
        api.MapPost(Path, async (HttpContext http, TContext db, DatabaseSession session, CancellationToken ct) =>
        {
            string user = http.User.FindFirstValue(AuthClaims.Subject) ?? throw new InvalidOperationException("Nobody is signed in.");
            http.Response.ContentType = ContentType;
            var rows = new OwnRows(http.Response.Body, ct);
            // One connection for all of it, which also says for whom the user acts.
            await db.Database.OpenConnectionAsync(ct).ConfigureAwait(false);
            await data.WriteAsync(db, session.Owners ?? [user], rows).ConfigureAwait(false);
            await db.Database.CloseConnectionAsync().ConfigureAwait(false);
            if (more is not null)
            {
                await more(http.RequestServices, user, rows).ConfigureAwait(false);
            }
        }).WithName(Call).WithTags("Own data").ExcludeFromDescription();
}
