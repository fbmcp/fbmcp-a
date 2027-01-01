// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth.Database;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace Fbmcp.Gateway.Data;

/// <summary>The sessions. One database for all copies of the gateway, so each of them knows every session.</summary>
internal sealed class GatewayDbContext(DbContextOptions<GatewayDbContext> options) : DbContext(options)
{
    public DbSet<Session> Sessions => Set<Session>();
    public DbSet<SignInAttempt> SignInAttempts => Set<SignInAttempt>();
    public DbSet<UsedNumber> UsedNumbers => Set<UsedNumber>();

    public static void UsePostgres(DbContextOptionsBuilder options, string connection) => options.UseNpgsql(connection).UseSnakeCaseNamingConvention();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        // None of these tables is written to the log of the database or to a backup, so an old session comes back from neither.
        // After a crash of the database they are empty, and everybody signs in again.
        modelBuilder.Entity<Session>(e =>
        {
            e.ToTable("sessions");
            e.IsUnlogged();
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.UserId).HasMaxLength(64);
            e.Property(x => x.KeycloakSession).HasMaxLength(64);
            e.Property(x => x.Browser).HasMaxLength(100);
            e.HasIndex(x => x.SecretHash).IsUnique();
            e.HasIndex(x => x.UserId);
            e.HasIndex(x => x.KeycloakSession);
            e.HasIndex(x => x.EndsAt);
        });
        modelBuilder.Entity<SignInAttempt>(e =>
        {
            e.ToTable("sign_in_attempts");
            e.IsUnlogged();
            e.HasKey(x => x.SecretHash);
            e.Property(x => x.ReturnTo).HasMaxLength(2000);
            e.HasIndex(x => x.EndsAt);
        });
        modelBuilder.Entity<UsedNumber>(e =>
        {
            e.ToTable("used_numbers");
            e.IsUnlogged();
            e.HasKey(x => new { x.SessionId, x.Number });
            e.Property(x => x.Number).HasMaxLength(32);
            e.HasIndex(x => x.EndsAt);
        });
    }
}

/// <summary>What the two accounts of the database may do. Users see and end only their own sessions.</summary>
internal static class DatabaseRules
{
    public static RowRules All { get; } = new RowRules()
        .Owned("sessions", "user_id", user: Rights.Read | Rights.Remove)
        .Common("sign_in_attempts", Rights.None, Rights.Read | Rights.Add | Rights.Remove)
        .Common("used_numbers", Rights.None, Rights.Read | Rights.Add | Rights.Remove);
}

/// <summary>For <c>dotnet ef migrations add</c>: no database is opened.</summary>
internal sealed class DesignTimeFactory : IDesignTimeDbContextFactory<GatewayDbContext>
{
    public GatewayDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<GatewayDbContext>();
        GatewayDbContext.UsePostgres(options, "Host=localhost;Database=fbmcp_gateway");
        return new GatewayDbContext(options.Options);
    }
}
