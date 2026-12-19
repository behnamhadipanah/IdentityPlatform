namespace IdentityPlatform.SharedKernel;

public abstract class Entity
{
    public Guid Id { get; protected set; } = Guid.CreateVersion7();
}

/// <summary>Entity that belongs to exactly one realm inside one tenant.</summary>
public abstract class RealmScopedEntity : Entity
{
    public Guid TenantId { get; protected set; }
    public Guid RealmId { get; protected set; }

    public bool BelongsTo(RealmScope scope) => TenantId == scope.TenantId && RealmId == scope.RealmId;
}

/// <summary>A validated tenant + realm pair. Only create it after verifying that the realm belongs to the tenant.</summary>
public readonly record struct RealmScope(Guid TenantId, Guid RealmId);
