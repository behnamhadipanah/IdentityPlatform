using IdentityPlatform.AccessControl.Application;
using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Application;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Clients.Domain;
using IdentityPlatform.Directory.Application;
using IdentityPlatform.Keys.Contracts;
using IdentityPlatform.Tenancy.Application;
using Microsoft.Extensions.Options;

namespace IdentityPlatform.Api;

public sealed class BootstrapOptions
{
    public const string Section = "Bootstrap";

    /// <summary>First platform administrator. Created once; change the password after first sign-in.</summary>
    public string? AdminUsername { get; set; }
    public string? AdminPassword { get; set; }
    public string? AdminEmail { get; set; }

    /// <summary>Redirect URIs of the "admin-console" public client (Angular Admin Console).</summary>
    public List<string> AdminConsoleRedirectUris { get; set; } = [];
    public List<string> AdminConsolePostLogoutRedirectUris { get; set; } = [];
    public List<string> AdminConsoleOrigins { get; set; } = [];

    /// <summary>
    /// Redirect URIs of the "account-console" public client (Angular Account Console) in the platform realm. Its tokens
    /// carry the "account" audience required by the account API. Other realms register their own "account-console".
    /// </summary>
    public List<string> AccountConsoleRedirectUris { get; set; } = [];
    public List<string> AccountConsolePostLogoutRedirectUris { get; set; } = [];
    public List<string> AccountConsoleOrigins { get; set; } = [];

    /// <summary>When set, a confidential "admin-cli" client with the platform-admin role is created with this secret (automation).</summary>
    public string? AdminCliSecret { get; set; }
}

/// <summary>Creates the platform tenant, master realm, first admin and built-in clients. Idempotent.</summary>
internal sealed class PlatformBootstrapper(
    TenancyService tenancy, DirectoryService directory, ClientService clients, RoleService roles, IRealmKeyStore keys,
    IOptions<BootstrapOptions> options, ILogger<PlatformBootstrapper> logger) : IStartupTask
{
    public const string AdminConsoleClientId = "admin-console";
    public const string AdminCliClientId = "admin-cli";
    public const string AccountConsoleClientId = "account-console";
    public const string AccountAudience = "account";

    public int Order => 0;

    public async Task ExecuteAsync(CancellationToken cancellationToken)
    {
        var o = options.Value;
        var scope = await tenancy.EnsurePlatformRealmAsync(cancellationToken);
        await keys.GetSigningCredentialsAsync(scope, cancellationToken);

        if (!string.IsNullOrWhiteSpace(o.AdminUsername) && !string.IsNullOrEmpty(o.AdminPassword))
        {
            var adminId = await directory.EnsureUserAsync(scope, o.AdminUsername, o.AdminPassword, o.AdminEmail, cancellationToken);
            await roles.EnsureAssignedAsync(scope, AdminPolicies.PlatformAdminRole, PrincipalType.User, adminId.ToString(), cancellationToken);
        }
        else
        {
            logger.LogWarning("Bootstrap:AdminUsername/AdminPassword not set; no platform administrator user was created.");
        }

        if (o.AdminConsoleRedirectUris.Count > 0)
        {
            await clients.EnsureAsync(scope, AdminConsoleClientId, ClientType.Public, new Client.Settings(
                "Admin Console", o.AdminConsoleRedirectUris, o.AdminConsolePostLogoutRedirectUris,
                [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], ["openid", "profile", "email"],
                o.AdminConsoleOrigins, [AdminPolicies.Audience]), null, cancellationToken);
        }

        if (o.AccountConsoleRedirectUris.Count > 0)
        {
            await clients.EnsureAsync(scope, AccountConsoleClientId, ClientType.Public, new Client.Settings(
                "Account Console", o.AccountConsoleRedirectUris, o.AccountConsolePostLogoutRedirectUris,
                [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], ["openid", "profile", "email"],
                o.AccountConsoleOrigins, [AccountAudience]), null, cancellationToken);
        }

        if (!string.IsNullOrEmpty(o.AdminCliSecret))
        {
            await clients.EnsureAsync(scope, AdminCliClientId, ClientType.Confidential, new Client.Settings(
                "Admin CLI", [], [], [GrantTypes.ClientCredentials], [], [], [AdminPolicies.Audience]), o.AdminCliSecret, cancellationToken);
            await roles.EnsureAssignedAsync(scope, AdminPolicies.PlatformAdminRole, PrincipalType.Client, AdminCliClientId, cancellationToken);
        }
    }
}
