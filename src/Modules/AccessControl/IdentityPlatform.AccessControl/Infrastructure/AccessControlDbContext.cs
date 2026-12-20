using IdentityPlatform.AccessControl.Domain;
using IdentityPlatform.BuildingBlocks;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.AccessControl.Infrastructure;

public sealed class AccessControlDbContext(DbContextOptions<AccessControlDbContext> options) : DbContext(options)
{
    public const string Schema = "access_control";

    public DbSet<Role> Roles => Set<Role>();
    public DbSet<RoleAssignment> Assignments => Set<RoleAssignment>();
    public DbSet<RoleComposite> Composites => Set<RoleComposite>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<Role>(e =>
        {
            e.ToTable("roles");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasMaxLength(100);
            e.Property(x => x.Description).HasMaxLength(500);
            e.Property(x => x.ClientId).HasMaxLength(100);
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.ClientId, x.Name }).IsUnique().AreNullsDistinct(false);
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
        modelBuilder.Entity<RoleComposite>(e =>
        {
            e.ToTable("role_composites");
            e.HasKey(x => new { x.ParentRoleId, x.ChildRoleId });
            e.HasIndex(x => x.ChildRoleId);
            e.HasOne<Role>().WithMany().HasForeignKey(x => x.ParentRoleId).OnDelete(DeleteBehavior.Cascade);
            e.HasOne<Role>().WithMany().HasForeignKey(x => x.ChildRoleId).OnDelete(DeleteBehavior.Cascade);
        });
    }
}

public sealed class AccessControlDesignTimeFactory : ModuleDesignTimeFactory<AccessControlDbContext>
{
    protected override string Schema => AccessControlDbContext.Schema;

    protected override AccessControlDbContext Create(DbContextOptions<AccessControlDbContext> options) => new(options);
}
