using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Protocol.Infrastructure;
using IdentityPlatform.Sessions.Contracts;
using IdentityPlatform.SharedKernel;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Protocol.Application;

/// <summary>Ends a deleted user's sessions and removes their codes, refresh tokens and email tickets.</summary>
internal sealed class UserDeletionCleanup(ProtocolDbContext db, ISessionStore sessions) : IUserDeletionListener
{
    public async Task OnUserDeletedAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken)
    {
        await sessions.RevokeAllForUserAsync(scope, userId, cancellationToken);
        await db.RefreshTokens.Where(t => t.TenantId == scope.TenantId && t.RealmId == scope.RealmId && t.UserId == userId).ExecuteDeleteAsync(cancellationToken);
        await db.AuthorizationCodes.Where(c => c.TenantId == scope.TenantId && c.RealmId == scope.RealmId && c.UserId == userId).ExecuteDeleteAsync(cancellationToken);
        await db.EmailVerificationTickets.Where(t => t.TenantId == scope.TenantId && t.RealmId == scope.RealmId && t.UserId == userId).ExecuteDeleteAsync(cancellationToken);
        await db.PasswordResetTickets.Where(t => t.TenantId == scope.TenantId && t.RealmId == scope.RealmId && t.UserId == userId).ExecuteDeleteAsync(cancellationToken);
    }
}
