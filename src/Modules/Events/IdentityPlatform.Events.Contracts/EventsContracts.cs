using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Events.Contracts;

/// <summary>User events the platform sends to realm webhooks. Names follow Keycloak's event types.</summary>
public static class RealmEventTypes
{
    /// <summary>A password reset email was sent to the user.</summary>
    public const string SendResetPassword = "SEND_RESET_PASSWORD";

    /// <summary>The user set a new password through a reset link.</summary>
    public const string ResetPassword = "RESET_PASSWORD";

    /// <summary>An administrator set the user's password.</summary>
    public const string UpdatePassword = "UPDATE_PASSWORD";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { SendResetPassword, ResetPassword, UpdatePassword };
}

/// <summary>
/// Queues a user event for every enabled webhook of the realm that subscribes to its type. Delivery happens in the
/// background with retries, so publishing never fails or slows the user's request because a receiver is down.
/// </summary>
public interface IRealmEventPublisher
{
    Task PublishAsync(RealmScope scope, string eventType, Guid userId, CancellationToken cancellationToken = default);
}
