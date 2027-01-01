// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth.Database;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace Fbmcp.Accounts.Data;

internal sealed class AccountsDbContext(DbContextOptions<AccountsDbContext> options) : DbContext(options)
{
    public DbSet<SignUpRequest> SignUpRequests => Set<SignUpRequest>();
    public DbSet<SignUp> SignUps => Set<SignUp>();
    public DbSet<Mail> Mails => Set<Mail>();
    public DbSet<MailCount> MailCounts => Set<MailCount>();
    public DbSet<UsedPuzzle> UsedPuzzles => Set<UsedPuzzle>();
    public DbSet<Recovery> Recoveries => Set<Recovery>();

    public DbSet<Departure> Departures => Set<Departure>();

    public DbSet<DeparturePart> DepartureParts => Set<DeparturePart>();

    public DbSet<DownloadLink> DownloadLinks => Set<DownloadLink>();

    public DbSet<Agreement> Agreements => Set<Agreement>();

    public static void UsePostgres(DbContextOptionsBuilder options, string connection) => options.UseNpgsql(connection).UseSnakeCaseNamingConvention();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<SignUpRequest>(e =>
        {
            e.ToTable("sign_up_requests");
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.Factor).HasMaxLength(20);
            e.Property(x => x.TermsVersion).HasMaxLength(40);
            e.HasIndex(x => x.NotBefore);
        });
        modelBuilder.Entity<SignUp>(e =>
        {
            e.ToTable("sign_ups");
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.UserId).HasMaxLength(64);
            e.Property(x => x.TermsVersion).HasMaxLength(40);
            e.HasIndex(x => x.EmailMark).IsUnique();
            e.HasIndex(x => x.UserId);
            e.HasIndex(x => x.AcceptedAt).HasFilter("finished_at IS NULL");
        });
        modelBuilder.Entity<Mail>(e =>
        {
            e.ToTable("mails");
            e.Property(x => x.Id).ValueGeneratedNever();
            e.HasIndex(x => x.NotBefore);
        });
        modelBuilder.Entity<MailCount>(e =>
        {
            e.ToTable("mail_counts");
            e.Property(x => x.Id).ValueGeneratedNever();
            e.HasIndex(x => new { x.Mark, x.At });
            e.HasIndex(x => x.At);
        });
        modelBuilder.Entity<UsedPuzzle>(e =>
        {
            e.ToTable("used_puzzles");
            e.Property(x => x.Id).ValueGeneratedNever();
            e.HasIndex(x => x.EndsAt);
        });
        modelBuilder.Entity<Recovery>(e =>
        {
            e.ToTable("recoveries");
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.UserId).HasMaxLength(64);
            e.Property(x => x.StartedBy).HasMaxLength(320);
            e.Property(x => x.Outcome).HasMaxLength(30);
            // One at a time for each user, also when two admins start it at once.
            e.HasIndex(x => x.UserId).IsUnique().HasFilter("outcome IS NULL");
            e.HasIndex(x => x.CancelHash);
            e.HasIndex(x => x.StartedAt);
        });
        modelBuilder.Entity<Departure>(e =>
        {
            e.ToTable("departures");
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.UserId).HasMaxLength(64);
            e.Property(x => x.StartedBy).HasMaxLength(320);
            e.Property(x => x.Step).HasConversion<string>().HasMaxLength(20);
            e.Property(x => x.Outcome).HasMaxLength(30);
            e.HasIndex(x => x.UserId).IsUnique().HasFilter("outcome IS NULL");
            e.HasIndex(x => x.CancelHash);
            e.HasIndex(x => x.StartedAt);
            e.HasIndex(x => x.NotBefore).HasFilter("outcome IS NULL");
            e.HasMany(x => x.Parts).WithOne().HasForeignKey(x => x.DepartureId).OnDelete(DeleteBehavior.Cascade);
        });
        modelBuilder.Entity<DeparturePart>(e =>
        {
            e.ToTable("departure_parts");
            e.HasKey(x => new { x.DepartureId, x.Step, x.Service });
            e.Property(x => x.Step).HasConversion<string>().HasMaxLength(20);
            e.Property(x => x.Service).HasMaxLength(64);
            e.Property(x => x.WaitsFor).HasMaxLength(200);
            e.HasIndex(x => new { x.Service, x.NotBefore }).HasFilter("done_at IS NULL");
        });
        modelBuilder.Entity<DownloadLink>(e =>
        {
            e.ToTable("download_links");
            e.HasKey(x => x.SecretHash);
            e.Property(x => x.UserId).HasMaxLength(64);
            e.HasIndex(x => x.UserId).IsUnique();
            e.HasIndex(x => x.EndsAt);
        });
        modelBuilder.Entity<Agreement>(e =>
        {
            e.ToTable("agreements");
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.UserId).HasMaxLength(64);
            e.Property(x => x.TermsVersion).HasMaxLength(40);
            e.HasIndex(x => new { x.UserId, x.TermsVersion }).IsUnique();
        });
    }
}

/// <summary>No user reads or writes here by themself: the account for users opens no table.</summary>
internal static class DatabaseRules
{
    public static RowRules All { get; } = new RowRules()
        .Common("sign_up_requests", Rights.None)
        .Common("sign_ups", Rights.None)
        .Common("mails", Rights.None)
        .Common("mail_counts", Rights.None, Rights.Read | Rights.Add | Rights.Remove)
        .Common("used_puzzles", Rights.None, Rights.Read | Rights.Add | Rights.Remove)
        .Common("recoveries", Rights.None)
        .Common("departures", Rights.None)
        .Common("departure_parts", Rights.None)
        .Common("download_links", Rights.None, Rights.Read | Rights.Add | Rights.Remove)
        .Common("agreements", Rights.None, Rights.Read | Rights.Add | Rights.Remove);
}

/// <summary>For <c>dotnet ef migrations add</c>: no database is opened.</summary>
internal sealed class DesignTimeFactory : IDesignTimeDbContextFactory<AccountsDbContext>
{
    public AccountsDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<AccountsDbContext>();
        AccountsDbContext.UsePostgres(options, "Host=localhost;Database=fbmcp_accounts");
        return new AccountsDbContext(options.Options);
    }
}
