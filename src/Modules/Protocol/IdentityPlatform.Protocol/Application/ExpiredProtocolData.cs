using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Protocol.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Protocol.Application;

/// <summary>Authorization codes, refresh tokens (also rotated and revoked ones), tickets and SAML replay entries past expiry.</summary>
public sealed class ExpiredProtocolData : IExpiredDataPurge
{
    public string Name => "protocol artifacts";

    public async Task<int> PurgeBatchAsync(IServiceProvider services, DateTimeOffset cutoff, int batchSize, CancellationToken ct)
    {
        var db = services.GetRequiredService<ProtocolDbContext>();
        // Refresh tokens stay until they expire even once used: reuse detection needs the consumed ones.
        return await db.AuthorizationCodes.Where(x => x.ExpiresAt < cutoff).OrderBy(x => x.ExpiresAt).Take(batchSize).ExecuteDeleteAsync(ct)
            + await db.RefreshTokens.Where(x => x.ExpiresAt < cutoff).OrderBy(x => x.ExpiresAt).Take(batchSize).ExecuteDeleteAsync(ct)
            + await db.EmailVerificationTickets.Where(x => x.ExpiresAt < cutoff).OrderBy(x => x.ExpiresAt).Take(batchSize).ExecuteDeleteAsync(ct)
            + await db.PasswordResetTickets.Where(x => x.ExpiresAt < cutoff).OrderBy(x => x.ExpiresAt).Take(batchSize).ExecuteDeleteAsync(ct)
            + await db.SamlRequestReplays.Where(x => x.ExpiresAt < cutoff).OrderBy(x => x.ExpiresAt).Take(batchSize).ExecuteDeleteAsync(ct);
    }
}
