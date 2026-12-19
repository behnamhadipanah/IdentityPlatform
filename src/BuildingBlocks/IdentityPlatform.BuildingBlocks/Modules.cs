using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.BuildingBlocks;

/// <summary>
/// A bounded context hosted in-process. Each module owns its schema, DbContext and migrations and exposes
/// other modules only its Contracts project. Modules can later be extracted to their own deployable.
/// </summary>
public interface IModule
{
    string Name { get; }

    void Register(IServiceCollection services, IConfiguration configuration);

    void MapEndpoints(IEndpointRouteBuilder endpoints);
}

/// <summary>Runs once at startup after migrations (for example to seed the platform realm).</summary>
public interface IStartupTask
{
    int Order { get; }

    Task ExecuteAsync(CancellationToken cancellationToken);
}

/// <summary>Applies a module's EF Core migrations.</summary>
public interface IModuleMigrator
{
    string Module { get; }

    Task MigrateAsync(CancellationToken cancellationToken);
}
