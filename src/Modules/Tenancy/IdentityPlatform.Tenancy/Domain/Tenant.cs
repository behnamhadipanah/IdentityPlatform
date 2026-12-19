using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Tenancy.Domain;

public enum TenantStatus
{
    Active,
    Suspended,
    Disabled,
}

public sealed class Tenant : Entity
{
    private Tenant()
    {
    }

    public string Slug { get; private set; } = default!;
    public string DisplayName { get; private set; } = default!;
    public TenantStatus Status { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset UpdatedAt { get; private set; }

    public static Result<Tenant> Create(string? slug, string? displayName, DateTimeOffset now)
    {
        var validSlug = SharedKernel.Slug.Create(slug, "slug");
        if (validSlug.IsFailure)
        {
            return validSlug.Error!;
        }

        var name = Text.Required(displayName, "displayName");
        if (name.IsFailure)
        {
            return name.Error!;
        }

        return new Tenant
        {
            Slug = validSlug.Value,
            DisplayName = name.Value,
            Status = TenantStatus.Active,
            CreatedAt = now,
            UpdatedAt = now,
        };
    }

    public Result Rename(string? displayName, DateTimeOffset now)
    {
        var name = Text.Required(displayName, "displayName");
        if (name.IsFailure)
        {
            return name.Error!;
        }

        DisplayName = name.Value;
        UpdatedAt = now;
        return Result.Success();
    }

    public Result ChangeStatus(TenantStatus target, DateTimeOffset now)
    {
        if (Status == TenantStatus.Disabled && target != TenantStatus.Disabled)
        {
            return Error.Conflict("tenant.disabled", "A disabled tenant cannot be reactivated.");
        }

        Status = target;
        UpdatedAt = now;
        return Result.Success();
    }

    public bool AcceptsAuthentication => Status == TenantStatus.Active;
}
