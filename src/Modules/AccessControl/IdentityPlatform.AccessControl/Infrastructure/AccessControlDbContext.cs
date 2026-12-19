using IdentityPlatform.AccessControl.Domain;
using IdentityPlatform.BuildingBlocks;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.AccessControl.Infrastructure;

public sealed class AccessControlDbContext(DbContextOptions<AccessControlDbContext> options) : DbContext(options)
{
    public const string Schema = "access_control";

    public DbSet<Role> Roles => Set<Role>();
    public DbSet<RoleAssignment> Assignments => Set<RoleAssignment>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<Role>(e =>
        {
            e.ToTable("roles");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasMaxLength(100);
            e.Property(x => x.Description).HasMaxLength(500);
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.Name }).IsUnique();
        });
        modelBuilder.Entity<RoleAssignment>(e =>
        {
            e.ToTable("role_assignments");
            e.HasKey(x => new { x.RoleId, x.PrincipalType, x.PrincipalId });
            e.Property(x => x.PrincipalType).HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.PrincipalId).HasMaxLength(100);
            e.HasIndex(x => new { x.PrincipalType, x.PrincipalId });
            e.HasOne<Role>().WithMany().HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade);
        });
    }
}

public sealed class AccessControlDesignTimeFactory : ModuleDesignTimeFactory<AccessControlDbContext>
{
    protected override string Schema => AccessControlDbContext.Schema;

    protected override AccessControlDbContext Create(DbContextOptions<AccessControlDbContext> options) => new(options);
}
