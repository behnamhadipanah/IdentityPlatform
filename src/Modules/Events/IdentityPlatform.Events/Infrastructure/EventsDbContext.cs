using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Events.Domain;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Events.Infrastructure;

public sealed class EventsDbContext(DbContextOptions<EventsDbContext> options) : DbContext(options)
{
    public const string Schema = "events";

    public DbSet<Webhook> Webhooks => Set<Webhook>();
    public DbSet<WebhookDelivery> Deliveries => Set<WebhookDelivery>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<Webhook>(e =>
        {
            e.ToTable("webhooks");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasMaxLength(100);
            e.Property(x => x.Url).HasMaxLength(2000);
            e.Property(x => x.SignatureHeader).HasMaxLength(100);
            e.Property(x => x.ProtectedSecret).HasMaxLength(1000);
            e.HasIndex(x => new { x.TenantId, x.RealmId });
        });
        modelBuilder.Entity<WebhookDelivery>(e =>
        {
            e.ToTable("webhook_deliveries");
            e.HasKey(x => x.Id);
            e.Property(x => x.EventType).HasMaxLength(64);
            e.Property(x => x.LastError).HasMaxLength(500);
            e.HasIndex(x => x.NextAttemptAt).HasFilter("\"NextAttemptAt\" IS NOT NULL");
            e.HasIndex(x => new { x.WebhookId, x.CreatedAt });
            e.HasOne<Webhook>().WithMany().HasForeignKey(x => x.WebhookId).OnDelete(DeleteBehavior.Cascade);
        });
    }
}

public sealed class EventsDesignTimeFactory : ModuleDesignTimeFactory<EventsDbContext>
{
    protected override string Schema => EventsDbContext.Schema;

    protected override EventsDbContext Create(DbContextOptions<EventsDbContext> options) => new(options);
}
