using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Federation.Domain;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Federation.Infrastructure;

public sealed class FederationDbContext(DbContextOptions<FederationDbContext> options) : DbContext(options)
{
    public const string Schema = "federation";

    public DbSet<IdentityProvider> IdentityProviders => Set<IdentityProvider>();
    public DbSet<FederatedIdentity> FederatedIdentities => Set<FederatedIdentity>();
    public DbSet<SamlAssertionReplay> SamlAssertionReplays => Set<SamlAssertionReplay>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<IdentityProvider>(e =>
        {
            e.ToTable("identity_providers");
            e.HasKey(x => x.Id);
            e.Property(x => x.Alias).HasMaxLength(50);
            e.Property(x => x.DisplayName).HasMaxLength(100);
            e.Property(x => x.Type).HasMaxLength(20);
            e.Property(x => x.SyncMode).HasMaxLength(20);
            e.Property(x => x.ProtectedClientSecret).HasMaxLength(2000);
            e.Property(x => x.Oidc).HasJsonbConversion();
            e.Property(x => x.Saml!).HasJsonbConversion();
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.Alias }).IsUnique();
        });
        modelBuilder.Entity<FederatedIdentity>(e =>
        {
            e.ToTable("federated_identities");
            e.HasKey(x => x.Id);
            e.Property(x => x.Alias).HasMaxLength(50);
            e.Property(x => x.Subject).HasMaxLength(255);
            e.Property(x => x.Username).HasMaxLength(254);
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.Alias, x.Subject }).IsUnique();
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.UserId, x.Alias }).IsUnique();
        });
        modelBuilder.Entity<SamlAssertionReplay>(e =>
        {
            e.ToTable("saml_assertion_replays");
            e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.AssertionHash }).IsUnique();
            e.HasIndex(x => x.ExpiresAt);
        });
    }
}

public sealed class FederationDesignTimeFactory : ModuleDesignTimeFactory<FederationDbContext>
{
    protected override string Schema => FederationDbContext.Schema;

    protected override FederationDbContext Create(DbContextOptions<FederationDbContext> options) => new(options);
}
