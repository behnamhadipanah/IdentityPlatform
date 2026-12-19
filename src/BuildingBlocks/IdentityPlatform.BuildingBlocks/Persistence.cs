using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.BuildingBlocks;

public static class ModulePersistence
{
    /// <summary>
    /// Resolves the connection string for a module. "ConnectionStrings:{module}" wins so that each module can move
    /// to its own database; otherwise all modules share "ConnectionStrings:IdentityPlatform" with separate schemas.
    /// </summary>
    public static string ConnectionString(IConfiguration configuration, string module) =>
        configuration.GetConnectionString(module)
        ?? configuration.GetConnectionString("IdentityPlatform")
        ?? throw new InvalidOperationException($"No connection string configured for module '{module}'.");

    public static IServiceCollection AddModuleDbContext<TContext>(
        this IServiceCollection services, IConfiguration configuration, string module, string schema)
        where TContext : DbContext
    {
        var connectionString = ConnectionString(configuration, module);
        services.AddDbContext<TContext>(options => options.UseNpgsql(
            connectionString,
            npgsql => npgsql.MigrationsHistoryTable("__ef_migrations_history", schema)));
        services.AddScoped<IModuleMigrator>(sp => new ModuleMigrator<TContext>(module, sp.GetRequiredService<TContext>()));
        return services;
    }

    private sealed class ModuleMigrator<TContext>(string module, TContext context) : IModuleMigrator
        where TContext : DbContext
    {
        public string Module => module;

        public Task MigrateAsync(CancellationToken cancellationToken) => context.Database.MigrateAsync(cancellationToken);
    }
}

/// <summary>Design-time factory base so `dotnet ef` can create a module context without the host.</summary>
public abstract class ModuleDesignTimeFactory<TContext> : Microsoft.EntityFrameworkCore.Design.IDesignTimeDbContextFactory<TContext>
    where TContext : DbContext
{
    protected abstract string Schema { get; }

    protected abstract TContext Create(DbContextOptions<TContext> options);

    public TContext CreateDbContext(string[] args)
    {
        var connectionString = Environment.GetEnvironmentVariable("IDP_DESIGN_CONNECTION")
            ?? "Host=localhost;Database=identityplatform;Username=postgres;Password=postgres";
        var options = new DbContextOptionsBuilder<TContext>()
            .UseNpgsql(connectionString, npgsql => npgsql.MigrationsHistoryTable("__ef_migrations_history", Schema))
            .Options;
        return Create(options);
    }
}

public static class JsonbPropertyExtensions
{
    /// <summary>Stores a small object (for example a string dictionary) as jsonb via System.Text.Json.</summary>
    public static Microsoft.EntityFrameworkCore.Metadata.Builders.PropertyBuilder<T> HasJsonbConversion<T>(
        this Microsoft.EntityFrameworkCore.Metadata.Builders.PropertyBuilder<T> builder)
        where T : class, new() =>
        builder
            .HasConversion(
                v => JsonbSerializer<T>.Serialize(v),
                v => JsonbSerializer<T>.Deserialize(v),
                new Microsoft.EntityFrameworkCore.ChangeTracking.ValueComparer<T>(
                    (a, b) => JsonbSerializer<T>.Serialize(a!) == JsonbSerializer<T>.Serialize(b!),
                    v => JsonbSerializer<T>.Serialize(v).GetHashCode(StringComparison.Ordinal),
                    v => JsonbSerializer<T>.Deserialize(JsonbSerializer<T>.Serialize(v))))
            .HasColumnType("jsonb");
}

public static class JsonbSerializer<T>
    where T : class, new()
{
    public static string Serialize(T value) => System.Text.Json.JsonSerializer.Serialize(value);

    public static T Deserialize(string json) => System.Text.Json.JsonSerializer.Deserialize<T>(json) ?? new T();
}
