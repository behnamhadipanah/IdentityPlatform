using IdentityPlatform.SharedKernel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.BuildingBlocks;

public static class ResultHttpExtensions
{
    public static IResult ToProblem(this Error error)
    {
        var status = error.Kind switch
        {
            ErrorKind.Validation => StatusCodes.Status400BadRequest,
            ErrorKind.NotFound => StatusCodes.Status404NotFound,
            ErrorKind.Conflict => StatusCodes.Status409Conflict,
            ErrorKind.Forbidden => StatusCodes.Status403Forbidden,
            ErrorKind.Unauthorized => StatusCodes.Status401Unauthorized,
            _ => StatusCodes.Status400BadRequest,
        };
        return Results.Problem(
            statusCode: status,
            title: UiText.T(error.Message),
            type: $"https://identityplatform.dev/errors/{error.Code}",
            extensions: new Dictionary<string, object?> { ["code"] = error.Code });
    }

    public static IResult ToHttp<T>(this Result<T> result, Func<T, IResult>? onSuccess = null) =>
        result.IsSuccess ? (onSuccess?.Invoke(result.Value) ?? Results.Ok(result.Value)) : result.Error!.ToProblem();

    public static IResult ToHttp(this Result result) =>
        result.IsSuccess ? Results.NoContent() : result.Error!.ToProblem();

    public static readonly Error RealmNotFound = Error.NotFound("realm.not_found", "Realm not found in this tenant.");

    /// <summary>
    /// Route group for "/api/v1/tenants/{tenantId}/realms/{realmId}/...". Validates that the realm belongs to the
    /// tenant before any handler runs and stores the <see cref="RealmScope"/> in HttpContext.Items.
    /// </summary>
    public static RouteGroupBuilder MapRealmAdminGroup(this IEndpointRouteBuilder endpoints, string suffix, string tag)
    {
        var group = endpoints.MapGroup($"/api/v1/tenants/{{tenantId:guid}}/realms/{{realmId:guid}}/{suffix}")
            .WithTags(tag)
            .RequireAuthorization(AdminPolicies.TenantAdmin);
        group.AddEndpointFilter(async (context, next) =>
        {
            var http = context.HttpContext;
            if (!Guid.TryParse(http.GetRouteValue("tenantId")?.ToString(), out var tenantId)
                || !Guid.TryParse(http.GetRouteValue("realmId")?.ToString(), out var realmId))
            {
                return RealmNotFound.ToProblem();
            }

            var validator = http.RequestServices.GetRequiredService<IRealmScopeValidator>();
            var scope = await validator.ValidateAsync(tenantId, realmId, http.RequestAborted);
            if (scope is null)
            {
                return RealmNotFound.ToProblem();
            }

            http.Items[typeof(RealmScope)] = scope.Value;
            return await next(context);
        });
        return group;
    }

    /// <summary>Reads the scope validated by <see cref="MapRealmAdminGroup"/>.</summary>
    public static RealmScope RealmScope(this HttpContext http) =>
        http.Items.TryGetValue(typeof(RealmScope), out var value) && value is RealmScope scope
            ? scope
            : throw new InvalidOperationException("Realm scope was not validated for this request.");
}
