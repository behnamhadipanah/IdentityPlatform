using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Directory.Application;
using IdentityPlatform.Directory.Application.Scim;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Directory.Domain;
using IdentityPlatform.Directory.Infrastructure;
using IdentityPlatform.SharedKernel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Directory.Api;

public sealed class DirectoryModule : IModule
{
    public string Name => "Directory";

    public void Register(IServiceCollection services, IConfiguration configuration)
    {
        services.AddModuleDbContext<DirectoryDbContext>(configuration, Name, DirectoryDbContext.Schema);
        // ASP.NET Core Identity hasher: PBKDF2-HMAC-SHA512, random salt, versioned format so the work factor can be raised.
        services.AddSingleton<IPasswordHasher<User>, PasswordHasher<User>>();
        services.AddScoped<DirectoryService>();
        services.AddScoped<IUserDirectory>(sp => sp.GetRequiredService<DirectoryService>());
        services.AddScoped<ScimService>();
        services.AddScoped<IScimProvisioning>(sp => sp.GetRequiredService<ScimService>());
    }

    public void MapEndpoints(IEndpointRouteBuilder endpoints)
    {
        var users = endpoints.MapRealmAdminGroup("users", "Users");
        users.MapPost("/", async (HttpContext http, CreateUserRequest request, DirectoryService service, CancellationToken ct) =>
            (await service.CreateUserAsync(http.RealmScope(), request, ct)).ToHttp(u => Results.Created($"{http.Request.Path}/{u.Id}", u)));
        users.MapGet("/", async (HttpContext http, int? page, int? pageSize, string? search, DirectoryService service, CancellationToken ct) =>
            Results.Ok(await service.ListUsersAsync(http.RealmScope(), new PageRequest(page ?? 1, pageSize ?? 20), search, ct)));
        users.MapGet("/{userId:guid}", async (HttpContext http, Guid userId, DirectoryService service, CancellationToken ct) =>
            (await service.GetUserAsync(http.RealmScope(), userId, ct)).ToHttp());
        users.MapPatch("/{userId:guid}", async (HttpContext http, Guid userId, UpdateUserRequest request, DirectoryService service, CancellationToken ct) =>
            (await service.UpdateUserAsync(http.RealmScope(), userId, request, ct)).ToHttp());
        users.MapDelete("/{userId:guid}", async (HttpContext http, Guid userId, DirectoryService service, CancellationToken ct) =>
            (await service.DeleteUserAsync(http.RealmScope(), userId, ct)).ToHttp());
        users.MapPost("/{userId:guid}/disable", async (HttpContext http, Guid userId, DirectoryService service, CancellationToken ct) =>
            (await service.SetUserEnabledAsync(http.RealmScope(), userId, false, ct)).ToHttp());
        users.MapPost("/{userId:guid}/enable", async (HttpContext http, Guid userId, DirectoryService service, CancellationToken ct) =>
            (await service.SetUserEnabledAsync(http.RealmScope(), userId, true, ct)).ToHttp());
        users.MapPut("/{userId:guid}/password", async (HttpContext http, Guid userId, SetPasswordRequest request, DirectoryService service, CancellationToken ct) =>
            (await service.SetPasswordAsync(http.RealmScope(), userId, request.Password, ct)).ToHttp());
        users.MapPost("/{userId:guid}/unlock", async (HttpContext http, Guid userId, DirectoryService service, CancellationToken ct) =>
            (await service.UnlockAsync(http.RealmScope(), userId, ct)).ToHttp());
        users.MapDelete("/{userId:guid}/credentials/otp", async (HttpContext http, Guid userId, DirectoryService service, CancellationToken ct) =>
            (await service.RemoveOtpAsync(http.RealmScope(), userId, ct)).ToHttp());
        users.MapGet("/{userId:guid}/credentials/passkeys", async (HttpContext http, Guid userId, DirectoryService service, CancellationToken ct) =>
            (await service.ListPasskeysAsync(http.RealmScope(), userId, ct)).ToHttp());
        users.MapDelete("/{userId:guid}/credentials/passkeys/{passkeyId:guid}", async (HttpContext http, Guid userId, Guid passkeyId, DirectoryService service, CancellationToken ct) =>
            (await service.RemovePasskeyAsync(http.RealmScope(), userId, passkeyId, ct)).ToHttp());

        var groups = endpoints.MapRealmAdminGroup("groups", "Groups");
        groups.MapPost("/", async (HttpContext http, GroupRequest request, DirectoryService service, CancellationToken ct) =>
            (await service.CreateGroupAsync(http.RealmScope(), request, ct)).ToHttp(g => Results.Created($"{http.Request.Path}/{g.Id}", g)));
        groups.MapGet("/", async (HttpContext http, int? page, int? pageSize, DirectoryService service, CancellationToken ct) =>
            Results.Ok(await service.ListGroupsAsync(http.RealmScope(), new PageRequest(page ?? 1, pageSize ?? 20), ct)));
        groups.MapPatch("/{groupId:guid}", async (HttpContext http, Guid groupId, GroupRequest request, DirectoryService service, CancellationToken ct) =>
            (await service.UpdateGroupAsync(http.RealmScope(), groupId, request, ct)).ToHttp());
        groups.MapDelete("/{groupId:guid}", async (HttpContext http, Guid groupId, DirectoryService service, CancellationToken ct) =>
            (await service.DeleteGroupAsync(http.RealmScope(), groupId, ct)).ToHttp());
        groups.MapGet("/{groupId:guid}/members", async (HttpContext http, Guid groupId, DirectoryService service, CancellationToken ct) =>
            (await service.ListMembersAsync(http.RealmScope(), groupId, ct)).ToHttp());
        groups.MapPut("/{groupId:guid}/members/{userId:guid}", async (HttpContext http, Guid groupId, Guid userId, DirectoryService service, CancellationToken ct) =>
            (await service.SetMembershipAsync(http.RealmScope(), groupId, userId, true, ct)).ToHttp());
        groups.MapDelete("/{groupId:guid}/members/{userId:guid}", async (HttpContext http, Guid groupId, Guid userId, DirectoryService service, CancellationToken ct) =>
            (await service.SetMembershipAsync(http.RealmScope(), groupId, userId, false, ct)).ToHttp());
    }
}
