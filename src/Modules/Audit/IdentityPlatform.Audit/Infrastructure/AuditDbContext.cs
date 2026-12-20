using IdentityPlatform.Audit.Domain;
using IdentityPlatform.BuildingBlocks;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Audit.Infrastructure;

public sealed class AuditDbContext(DbContextOptions<AuditDbContext> options) : DbContext(options)
{
    public const string Schema = "audit";

    public DbSet<AuditEvent> Events => Set<AuditEvent>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<AuditEvent>(e =>
        {
            e.ToTable("audit_events");
            e.HasKey(x => x.Id);
            e.Property(x => x.ActorType).HasMaxLength(32);
            e.Property(x => x.ActorId).HasMaxLength(200);
            e.Property(x => x.Action).HasMaxLength(100);
            e.Property(x => x.Outcome).HasMaxLength(32);
            e.Property(x => x.TargetType).HasMaxLength(64);
            e.Property(x => x.TargetId).HasMaxLength(200);
            e.Property(x => x.CorrelationId).HasMaxLength(128);
            e.Property(x => x.Details).HasJsonbConversion();
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.OccurredAt });
            e.HasIndex(x => x.OccurredAt);
            e.Property(x => x.PreviousHash).HasMaxLength(64);
            e.Property(x => x.Hash).HasMaxLength(64);
            e.HasIndex(x => x.Sequence).IsUnique();
        });
    }
}

public sealed class AuditDesignTimeFactory : ModuleDesignTimeFactory<AuditDbContext>
{
    protected override string Schema => AuditDbContext.Schema;

    protected override AuditDbContext Create(DbContextOptions<AuditDbContext> options) => new(options);
}
