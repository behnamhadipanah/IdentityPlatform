using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Keys.Domain;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Keys.Infrastructure;

public sealed class KeysDbContext(DbContextOptions<KeysDbContext> options) : DbContext(options)
{
    public const string Schema = "keys";

    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<SigningKey>(e =>
        {
            e.ToTable("signing_keys");
            e.HasKey(x => x.Id);
            e.Property(x => x.KeyId).HasMaxLength(64);
            e.Property(x => x.Algorithm).HasMaxLength(16);
            e.Property(x => x.PublicJwk).HasColumnType("jsonb");
            e.Property(x => x.Status).HasConversion<string>().HasMaxLength(16);
            e.HasIndex(x => x.KeyId).IsUnique();
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.Status });
            // At most one active key per realm.
            e.HasIndex(x => new { x.TenantId, x.RealmId }).IsUnique().HasFilter("\"Status\" = 'Active'").HasDatabaseName("ix_signing_keys_one_active");
        });
    }
}

public sealed class KeysDesignTimeFactory : ModuleDesignTimeFactory<KeysDbContext>
{
    protected override string Schema => KeysDbContext.Schema;

    protected override KeysDbContext Create(DbContextOptions<KeysDbContext> options) => new(options);
}
