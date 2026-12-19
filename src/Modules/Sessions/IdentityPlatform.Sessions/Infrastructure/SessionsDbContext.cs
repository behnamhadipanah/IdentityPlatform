using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Sessions.Domain;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Sessions.Infrastructure;

public sealed class SessionsDbContext(DbContextOptions<SessionsDbContext> options) : DbContext(options)
{
    public const string Schema = "sessions";

    public DbSet<UserSession> Sessions => Set<UserSession>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<UserSession>(e =>
        {
            e.ToTable("user_sessions");
            e.HasKey(x => x.Id);
            e.Property(x => x.IpAddress).HasMaxLength(64);
            e.Property(x => x.UserAgent).HasMaxLength(300);
            e.Property(x => x.RevokedReason).HasMaxLength(64);
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.UserId });
            e.HasIndex(x => x.ExpiresAt);
        });
    }
}

public sealed class SessionsDesignTimeFactory : ModuleDesignTimeFactory<SessionsDbContext>
{
    protected override string Schema => SessionsDbContext.Schema;

    protected override SessionsDbContext Create(DbContextOptions<SessionsDbContext> options) => new(options);
}
