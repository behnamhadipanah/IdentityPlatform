using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Domain;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Clients.Infrastructure;

public sealed class ClientsDbContext(DbContextOptions<ClientsDbContext> options) : DbContext(options)
{
    public const string Schema = "clients";

    public DbSet<Client> Clients => Set<Client>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<Client>(e =>
        {
            e.ToTable("clients");
            e.HasKey(x => x.Id);
            e.Property(x => x.ClientId).HasMaxLength(100);
            e.Property(x => x.DisplayName).HasMaxLength(200);
            e.Property(x => x.Type).HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Protocol).HasMaxLength(20).HasDefaultValue(IdentityPlatform.Clients.Contracts.ClientProtocols.OpenIdConnect);
            e.Property(x => x.Saml!).HasJsonbConversion();
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.ClientId }).IsUnique();
        });
    }
}

public sealed class ClientsDesignTimeFactory : ModuleDesignTimeFactory<ClientsDbContext>
{
    protected override string Schema => ClientsDbContext.Schema;

    protected override ClientsDbContext Create(DbContextOptions<ClientsDbContext> options) => new(options);
}
