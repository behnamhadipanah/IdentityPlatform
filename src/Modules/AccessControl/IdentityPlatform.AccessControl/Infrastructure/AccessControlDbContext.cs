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
    public DbSet<AuthzResource> Resources => Set<AuthzResource>();
    public DbSet<AuthzPolicy> Policies => Set<AuthzPolicy>();
    public DbSet<AuthzPermission> Permissions => Set<AuthzPermission>();
    public DbSet<PermissionTicket> Tickets => Set<PermissionTicket>();
    public DbSet<ResourcePermissionGrant> Grants => Set<ResourcePermissionGrant>();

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
        modelBuilder.Entity<AuthzResource>(e =>
        {
            e.ToTable("authz_resources");
            e.HasKey(x => x.Id);
            e.Property(x => x.ResourceServer).HasMaxLength(100);
            e.Property(x => x.Name).HasMaxLength(100);
            e.Property(x => x.DisplayName).HasMaxLength(200);
            e.Property(x => x.Type).HasMaxLength(100);
            e.Property(x => x.Attributes).HasJsonbConversion();
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.ResourceServer, x.OwnerId, x.Name }).IsUnique().AreNullsDistinct(false);
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.OwnerId });
        });
        modelBuilder.Entity<AuthzPolicy>(e =>
        {
            e.ToTable("authz_policies");
            e.HasKey(x => x.Id);
            e.Property(x => x.ResourceServer).HasMaxLength(100);
            e.Property(x => x.Name).HasMaxLength(100);
            e.Property(x => x.Description).HasMaxLength(500);
            e.Property(x => x.Type).HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Logic).HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Definition).HasJsonbConversion();
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.ResourceServer, x.Name }).IsUnique();
        });
        modelBuilder.Entity<AuthzPermission>(e =>
        {
            e.ToTable("authz_permissions");
            e.HasKey(x => x.Id);
            e.Property(x => x.ResourceServer).HasMaxLength(100);
            e.Property(x => x.Name).HasMaxLength(100);
            e.Property(x => x.Description).HasMaxLength(500);
            e.Property(x => x.ResourceType).HasMaxLength(100);
            e.Property(x => x.Strategy).HasConversion<string>().HasMaxLength(16);
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.ResourceServer, x.Name }).IsUnique();
        });
        modelBuilder.Entity<PermissionTicket>(e =>
        {
            e.ToTable("permission_tickets");
            e.HasKey(x => x.Id);
            e.Property(x => x.ResourceServer).HasMaxLength(100);
            e.Property(x => x.TicketHash).HasMaxLength(64);
            e.Property(x => x.Permissions).HasJsonbConversion();
            e.HasIndex(x => x.TicketHash).IsUnique();
            e.HasIndex(x => x.ExpiresAt);
        });
        modelBuilder.Entity<ResourcePermissionGrant>(e =>
        {
            e.ToTable("resource_permission_grants");
            e.HasKey(x => x.Id);
            e.Property(x => x.ResourceServer).HasMaxLength(100);
            e.HasIndex(x => new { x.ResourceId, x.RequesterId }).IsUnique();
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.OwnerId });
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.RequesterId });
            e.HasOne<AuthzResource>().WithMany().HasForeignKey(x => x.ResourceId).OnDelete(DeleteBehavior.Cascade);
        });
    }
}

public sealed class AccessControlDesignTimeFactory : ModuleDesignTimeFactory<AccessControlDbContext>
{
    protected override string Schema => AccessControlDbContext.Schema;

    protected override AccessControlDbContext Create(DbContextOptions<AccessControlDbContext> options) => new(options);
}
