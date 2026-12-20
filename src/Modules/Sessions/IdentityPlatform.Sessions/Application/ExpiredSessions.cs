using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Sessions.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Sessions.Application;

/// <summary>SSO sessions past their absolute expiry, or revoked before the cutoff.</summary>
public sealed class ExpiredSessions : IExpiredDataPurge
{
    public string Name => "sessions";

    public Task<int> PurgeBatchAsync(IServiceProvider services, DateTimeOffset cutoff, int batchSize, CancellationToken ct) =>
        services.GetRequiredService<SessionsDbContext>().Sessions
            .Where(s => s.ExpiresAt < cutoff || s.RevokedAt < cutoff)
            .OrderBy(s => s.ExpiresAt).Take(batchSize).ExecuteDeleteAsync(ct);
}
