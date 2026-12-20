using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Protocol.Application;
using IdentityPlatform.Protocol.Infrastructure;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Protocol.Api;

public sealed class ProtocolModule : IModule
{
    public string Name => "Protocol";

    public void Register(IServiceCollection services, IConfiguration configuration)
    {
        services.AddModuleDbContext<ProtocolDbContext>(configuration, Name, ProtocolDbContext.Schema);
        services.AddScoped<TokenIssuer>();
        services.AddSingleton<IExpiredDataPurge, ExpiredProtocolData>();
        services.AddScoped<AccessTokenValidator>();
        services.AddScoped<IdentityPlatform.Directory.Contracts.IUserDeletionListener, UserDeletionCleanup>();
        services.AddScoped<ClientAuthenticator>();
        services.AddSingleton<SessionCookie>();
        services.AddSingleton<LoginTicketProtector>();
        services.AddSingleton<PasskeyStateProtector>();
        services.AddSingleton<BrokerCookies>();
        services.AddSingleton<SamlRequestProtector>();
        services.Configure<LoginUiOptions>(configuration.GetSection(LoginUiOptions.Section));
        services.AddAntiforgery(options =>
        {
            options.Cookie.Name = "idp_csrf";
            options.Cookie.HttpOnly = true;
            options.Cookie.SameSite = Microsoft.AspNetCore.Http.SameSiteMode.Strict;
            options.Cookie.SecurePolicy = Microsoft.AspNetCore.Http.CookieSecurePolicy.SameAsRequest;
        });

        services.AddAuthentication(AdminPolicies.Scheme)
            .AddScheme<AuthenticationSchemeOptions, PlatformAdminAuthenticationHandler>(AdminPolicies.Scheme, null);
        services.AddAuthorizationBuilder()
            .AddPolicy(AdminPolicies.PlatformAdmin, policy => policy
                .AddAuthenticationSchemes(AdminPolicies.Scheme)
                .RequireAuthenticatedUser()
                .RequireRole(AdminPolicies.PlatformAdminRole))
            .AddPolicy(AdminPolicies.TenantAdmin, policy => policy
                .AddAuthenticationSchemes(AdminPolicies.Scheme)
                .RequireAuthenticatedUser()
                .AddRequirements(new TenantAdminRequirement()))
            .AddPolicy(AdminPolicies.AdminApiUser, policy => policy
                .AddAuthenticationSchemes(AdminPolicies.Scheme)
                .RequireAuthenticatedUser());
        services.AddSingleton<Microsoft.AspNetCore.Authorization.IAuthorizationHandler, TenantAdminHandler>();
    }

    public void MapEndpoints(IEndpointRouteBuilder endpoints) => OidcEndpoints.Map(endpoints);
}
