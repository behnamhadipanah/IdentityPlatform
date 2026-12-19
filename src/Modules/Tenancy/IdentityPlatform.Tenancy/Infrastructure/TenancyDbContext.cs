using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Tenancy.Domain;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Tenancy.Infrastructure;

public sealed class TenancyDbContext(DbContextOptions<TenancyDbContext> options) : DbContext(options)
{
    public const string Schema = "tenancy";

    public DbSet<Tenant> Tenants => Set<Tenant>();
    public DbSet<Realm> Realms => Set<Realm>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<Tenant>(e =>
        {
            e.ToTable("tenants");
            e.HasKey(x => x.Id);
            e.Property(x => x.Slug).HasMaxLength(63);
            e.Property(x => x.DisplayName).HasMaxLength(200);
            e.Property(x => x.Status).HasConversion<string>().HasMaxLength(16);
            e.HasIndex(x => x.Slug).IsUnique();
        });
        modelBuilder.Entity<Realm>(e =>
        {
            e.ToTable("realms");
            e.HasKey(x => x.Id);
            e.Property(x => x.Slug).HasMaxLength(63);
            e.Property(x => x.DisplayName).HasMaxLength(200);
            e.Property(x => x.Status).HasConversion<string>().HasMaxLength(16);
            e.HasIndex(x => new { x.TenantId, x.Slug }).IsUnique();
            e.HasOne<Tenant>().WithMany().HasForeignKey(x => x.TenantId).OnDelete(DeleteBehavior.Restrict);
            e.OwnsOne(x => x.Settings, s => s.ToJson("settings"));
        });
    }
}

public sealed class TenancyDesignTimeFactory : ModuleDesignTimeFactory<TenancyDbContext>
{
    protected override string Schema => TenancyDbContext.Schema;

    protected override TenancyDbContext Create(DbContextOptions<TenancyDbContext> options) => new(options);
}
