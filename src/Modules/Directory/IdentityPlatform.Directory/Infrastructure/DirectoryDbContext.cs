using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Directory.Domain;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Directory.Infrastructure;

public sealed class DirectoryDbContext(DbContextOptions<DirectoryDbContext> options) : DbContext(options)
{
    public const string Schema = "directory";

    public DbSet<User> Users => Set<User>();
    public DbSet<PasswordCredential> PasswordCredentials => Set<PasswordCredential>();
    public DbSet<OtpCredential> OtpCredentials => Set<OtpCredential>();
    public DbSet<PasskeyCredential> PasskeyCredentials => Set<PasskeyCredential>();
    public DbSet<Group> Groups => Set<Group>();
    public DbSet<GroupMembership> GroupMemberships => Set<GroupMembership>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<User>(e =>
        {
            e.ToTable("users");
            e.HasKey(x => x.Id);
            e.Property(x => x.Username).HasMaxLength(100);
            e.Property(x => x.Email).HasMaxLength(254);
            e.Property(x => x.FirstName).HasMaxLength(100);
            e.Property(x => x.LastName).HasMaxLength(100);
            e.Property(x => x.Attributes).HasJsonbConversion();
            e.Property(x => x.ExternalId).HasMaxLength(User.MaxExternalIdLength);
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.Username }).IsUnique();
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.ExternalId });
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.Email }).IsUnique().HasFilter("\"Email\" IS NOT NULL");
        });
        modelBuilder.Entity<PasswordCredential>(e =>
        {
            e.ToTable("password_credentials");
            e.HasKey(x => x.UserId);
            e.Property(x => x.Hash).HasMaxLength(512);
            e.HasOne<User>().WithOne().HasForeignKey<PasswordCredential>(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });
        modelBuilder.Entity<OtpCredential>(e =>
        {
            e.ToTable("otp_credentials");
            e.HasKey(x => x.UserId);
            e.Property(x => x.ProtectedSecret).HasMaxLength(1000);
            e.HasOne<User>().WithOne().HasForeignKey<OtpCredential>(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });
        modelBuilder.Entity<PasskeyCredential>(e =>
        {
            e.ToTable("passkey_credentials");
            e.HasKey(x => x.Id);
            e.Property(x => x.CredentialId).HasMaxLength(1023);
            e.Property(x => x.PublicKey).HasMaxLength(2048);
            e.Property(x => x.Name).HasMaxLength(PasskeyCredential.MaxNameLength);
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.CredentialId }).IsUnique();
            e.HasIndex(x => x.UserId);
            e.HasOne<User>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });
        modelBuilder.Entity<Group>(e =>
        {
            e.ToTable("groups");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasMaxLength(100);
            e.Property(x => x.Description).HasMaxLength(500);
            e.Property(x => x.ExternalId).HasMaxLength(User.MaxExternalIdLength);
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.Name }).IsUnique();
        });
        modelBuilder.Entity<GroupMembership>(e =>
        {
            e.ToTable("group_memberships");
            e.HasKey(x => new { x.GroupId, x.UserId });
            e.HasIndex(x => x.UserId);
            e.HasOne<Group>().WithMany().HasForeignKey(x => x.GroupId).OnDelete(DeleteBehavior.Cascade);
            e.HasOne<User>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });
    }
}

public sealed class DirectoryDesignTimeFactory : ModuleDesignTimeFactory<DirectoryDbContext>
{
    protected override string Schema => DirectoryDbContext.Schema;

    protected override DirectoryDbContext Create(DbContextOptions<DirectoryDbContext> options) => new(options);
}
