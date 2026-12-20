using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.AccessControl.Infrastructure;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.SharedKernel;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.AccessControl.Application;

/// <summary>Removes a deleted user's role assignments, the UMA resources they own and the access shared with them.</summary>
internal sealed class UserDeletionCleanup(AccessControlDbContext db) : IUserDeletionListener
{
    public async Task OnUserDeletedAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken)
    {
        var principalId = userId.ToString();
        await db.Assignments
            .Where(a => a.PrincipalType == PrincipalType.User && a.PrincipalId == principalId
                && db.Roles.Any(r => r.Id == a.RoleId && r.TenantId == scope.TenantId && r.RealmId == scope.RealmId))
            .ExecuteDeleteAsync(cancellationToken);
        await db.Grants
            .Where(g => g.TenantId == scope.TenantId && g.RealmId == scope.RealmId && (g.RequesterId == userId || g.OwnerId == userId))
            .ExecuteDeleteAsync(cancellationToken);
        await db.Resources
            .Where(r => r.TenantId == scope.TenantId && r.RealmId == scope.RealmId && r.OwnerId == userId)
            .ExecuteDeleteAsync(cancellationToken);
    }
}
