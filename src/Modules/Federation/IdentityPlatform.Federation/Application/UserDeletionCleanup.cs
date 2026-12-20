using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Federation.Infrastructure;
using IdentityPlatform.SharedKernel;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Federation.Application;

/// <summary>Removes a deleted user's links to external identity provider accounts.</summary>
internal sealed class UserDeletionCleanup(FederationDbContext db) : IUserDeletionListener
{
    public Task OnUserDeletedAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken) =>
        db.FederatedIdentities
            .Where(f => f.TenantId == scope.TenantId && f.RealmId == scope.RealmId && f.UserId == userId)
            .ExecuteDeleteAsync(cancellationToken);
}
