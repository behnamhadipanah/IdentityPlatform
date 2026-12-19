using System.Threading.RateLimiting;
using IdentityPlatform.AccessControl.Api;
using IdentityPlatform.Api;
using IdentityPlatform.Audit.Api;
using IdentityPlatform.Events.Api;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Api;
using IdentityPlatform.Directory.Api;
using IdentityPlatform.Keys.Api;
using IdentityPlatform.Protocol.Api;
using IdentityPlatform.Sessions.Api;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Api;
using IdentityPlatform.Tenancy.Infrastructure;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.HttpOverrides;
using Npgsql;
using OpenTelemetry;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddIdentityPlatform(builder.Configuration, builder.Environment);

var app = builder.Build();
await app.InitializeIdentityPlatformAsync();
app.UseIdentityPlatform();
await app.RunAsync();

public partial class Program;

internal static class HostSetup
{
    private static readonly IModule[] Modules =
    [
        new AuditModule(), new TenancyModule(), new KeysModule(), new ClientsModule(), new DirectoryModule(),
        new AccessControlModule(), new SessionsModule(), new ProtocolModule(), new EventsModule(),
    ];

    public static IServiceCollection AddIdentityPlatform(this IServiceCollection services, IConfiguration configuration, IWebHostEnvironment environment)
    {
        services.AddSingleton<IClock, SystemClock>();
        services.AddHttpContextAccessor();
        services.AddScoped<ICurrentActor, HttpCurrentActor>();
        services.AddProblemDetails();
        services.AddOpenApi();
        services.Configure<BootstrapOptions>(configuration.GetSection(BootstrapOptions.Section));
        services.AddScoped<IStartupTask, PlatformBootstrapper>();
        services.AddEmail(configuration);

        foreach (var module in Modules)
        {
            module.Register(services, configuration);
        }

        // Data Protection encrypts signing keys at rest and the SSO cookie. The key ring must be persisted and
        // shared by all instances; in production back it with a KMS/HSM (see docs/adr/0003).
        var dataProtection = services.AddDataProtection().SetApplicationName("IdentityPlatform");
        if (configuration["DataProtection:KeysPath"] is { Length: > 0 } keysPath)
        {
            dataProtection.PersistKeysToFileSystem(new DirectoryInfo(keysPath));
        }

        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            var permits = configuration.GetValue("RateLimiting:ProtocolPermitsPerMinute", 60);
            options.AddPolicy(RateLimitPolicies.Protocol, http => RateLimitPartition.GetFixedWindowLimiter(
                http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = permits, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
        });

        services.Configure<ForwardedHeadersOptions>(options =>
        {
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            foreach (var proxy in configuration.GetSection("ForwardedHeaders:KnownProxies").Get<string[]>() ?? [])
            {
                options.KnownProxies.Add(System.Net.IPAddress.Parse(proxy));
            }
        });

        services.AddHealthChecks().AddDbContextCheck<TenancyDbContext>("postgres", tags: ["ready"]);

        var otel = services.AddOpenTelemetry()
            .ConfigureResource(r => r.AddService("identityplatform-api"))
            .WithTracing(t => t.AddAspNetCoreInstrumentation().AddHttpClientInstrumentation().AddNpgsql())
            .WithMetrics(m => m.AddAspNetCoreInstrumentation().AddHttpClientInstrumentation().AddRuntimeInstrumentationIfAvailable());
        if (!string.IsNullOrEmpty(configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]))
        {
            otel.UseOtlpExporter();
        }

        return services;
    }

    private static MeterProviderBuilder AddRuntimeInstrumentationIfAvailable(this MeterProviderBuilder builder) =>
        builder.AddMeter("System.Runtime", "Microsoft.AspNetCore.Hosting", "Microsoft.AspNetCore.Server.Kestrel");

    public static async Task InitializeIdentityPlatformAsync(this WebApplication app)
    {
        using var scope = app.Services.CreateScope();
        var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("Startup");
        if (app.Configuration.GetValue("Database:MigrateOnStartup", true))
        {
            foreach (var migrator in scope.ServiceProvider.GetServices<IModuleMigrator>())
            {
                logger.LogInformation("Applying migrations for module {Module}", migrator.Module);
                await migrator.MigrateAsync(CancellationToken.None);
            }
        }

        foreach (var task in scope.ServiceProvider.GetServices<IStartupTask>().OrderBy(t => t.Order))
        {
            await task.ExecuteAsync(CancellationToken.None);
        }
    }

    public static void UseIdentityPlatform(this WebApplication app)
    {
        app.UseForwardedHeaders();
        app.UseExceptionHandler();
        app.UseStatusCodePages();
        app.Use(async (context, next) =>
        {
            var headers = context.Response.Headers;
            headers.XContentTypeOptions = "nosniff";
            headers.XFrameOptions = "DENY";
            headers["Referrer-Policy"] = "no-referrer";
            headers.ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'";
            if (context.Request.Headers.TryGetValue("X-Correlation-ID", out var correlation)
                && correlation.ToString() is { Length: > 0 and <= 64 } id && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            {
                context.TraceIdentifier = id;
            }

            headers["X-Correlation-ID"] = context.TraceIdentifier;
            await next();
        });
        app.UseRateLimiter();
        app.UseAuthentication();
        app.UseAuthorization();

        app.MapOpenApi("/openapi/{documentName}.json");
        app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false });
        app.MapHealthChecks("/health/ready", new HealthCheckOptions { Predicate = c => c.Tags.Contains("ready") });
        foreach (var module in Modules)
        {
            module.MapEndpoints(app);
        }
    }
}
