using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Protocol.Domain;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Protocol.Infrastructure;

/// <summary>Short-lived protocol transaction state only. Users, clients and sessions belong to other modules.</summary>
public sealed class ProtocolDbContext(DbContextOptions<ProtocolDbContext> options) : DbContext(options)
{
    public const string Schema = "protocol";

    public DbSet<AuthorizationCode> AuthorizationCodes => Set<AuthorizationCode>();
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();
    public DbSet<EmailVerificationTicket> EmailVerificationTickets => Set<EmailVerificationTicket>();
    public DbSet<PasswordResetTicket> PasswordResetTickets => Set<PasswordResetTicket>();
    public DbSet<SamlRequestReplay> SamlRequestReplays => Set<SamlRequestReplay>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<AuthorizationCode>(e =>
        {
            e.ToTable("authorization_codes");
            e.HasKey(x => x.Id);
            e.Property(x => x.ClientId).HasMaxLength(100);
            e.Property(x => x.RedirectUri).HasMaxLength(2000);
            e.Property(x => x.Nonce).HasMaxLength(500);
            e.Property(x => x.CodeChallenge).HasMaxLength(128);
            e.HasIndex(x => x.CodeHash).IsUnique();
            e.HasIndex(x => x.ExpiresAt);
        });
        modelBuilder.Entity<RefreshToken>(e =>
        {
            e.ToTable("refresh_tokens");
            e.HasKey(x => x.Id);
            e.Property(x => x.ClientId).HasMaxLength(100);
            e.HasIndex(x => x.TokenHash).IsUnique();
            e.HasIndex(x => x.FamilyId);
            e.HasIndex(x => x.SessionId);
            e.HasIndex(x => x.ExpiresAt);
        });
        modelBuilder.Entity<EmailVerificationTicket>(e =>
        {
            e.ToTable("email_verification_tickets");
            e.HasKey(x => x.Id);
            e.Property(x => x.Email).HasMaxLength(254);
            e.Property(x => x.ClientId).HasMaxLength(100);
            e.Property(x => x.ReturnQuery).HasMaxLength(8000);
            e.HasIndex(x => x.TokenHash).IsUnique();
            e.HasIndex(x => x.UserId);
            e.HasIndex(x => x.ExpiresAt);
        });
        modelBuilder.Entity<PasswordResetTicket>(e =>
        {
            e.ToTable("password_reset_tickets");
            e.HasKey(x => x.Id);
            e.Property(x => x.Email).HasMaxLength(254);
            e.Property(x => x.ReturnQuery).HasMaxLength(8000);
            e.HasIndex(x => x.TokenHash).IsUnique();
            e.HasIndex(x => x.UserId);
            e.HasIndex(x => x.ExpiresAt);
        });
        modelBuilder.Entity<SamlRequestReplay>(e =>
        {
            e.ToTable("saml_request_replays");
            e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.TenantId, x.RealmId, x.RequestHash }).IsUnique();
            e.HasIndex(x => x.ExpiresAt);
        });
    }
}

public sealed class ProtocolDesignTimeFactory : ModuleDesignTimeFactory<ProtocolDbContext>
{
    protected override string Schema => ProtocolDbContext.Schema;

    protected override ProtocolDbContext Create(DbContextOptions<ProtocolDbContext> options) => new(options);
}
