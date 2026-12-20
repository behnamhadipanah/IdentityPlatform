using System.Reflection;
using System.Threading.RateLimiting;
using IdentityPlatform.AccessControl.Api;
using IdentityPlatform.Api;
using IdentityPlatform.Audit.Api;
using IdentityPlatform.Events.Api;
using IdentityPlatform.Federation.Api;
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
        new AccessControlModule(), new SessionsModule(), new FederationModule(), new ProtocolModule(), new EventsModule(),
    ];

    public static IServiceCollection AddIdentityPlatform(this IServiceCollection services, IConfiguration configuration, IWebHostEnvironment environment)
    {
        services.AddSingleton<IClock, SystemClock>();
        services.AddHttpContextAccessor();
        services.AddScoped<ICurrentActor, HttpCurrentActor>();
        services.AddProblemDetails();
        services.Configure<Microsoft.AspNetCore.Server.Kestrel.Core.KestrelServerOptions>(o => o.AddServerHeader = false);
        services.AddOpenApi();
        services.Configure<BootstrapOptions>(configuration.GetSection(BootstrapOptions.Section));
        services.AddScoped<IStartupTask, PlatformBootstrapper>();
        services.AddEmail(configuration);
        services.Configure<MaintenanceOptions>(configuration.GetSection(MaintenanceOptions.Section));
        services.AddSingleton<ExpiredDataPurger>();
        services.AddHostedService(sp => sp.GetRequiredService<ExpiredDataPurger>());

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
            options.OnRejected = (context, _) =>
            {
                var policy = context.HttpContext.GetEndpoint()?.Metadata.GetMetadata<Microsoft.AspNetCore.RateLimiting.EnableRateLimitingAttribute>()?.PolicyName ?? "global";
                PlatformMetrics.RateLimited.Add(1, new KeyValuePair<string, object?>("policy", policy));
                return ValueTask.CompletedTask;
            };
            var permits = configuration.GetValue("RateLimiting:ProtocolPermitsPerMinute", 60);
            options.AddPolicy(RateLimitPolicies.Protocol, http => RateLimitPartition.GetFixedWindowLimiter(
                http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = permits, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
            var scimPermits = configuration.GetValue("RateLimiting:ScimPermitsPerMinute", 1200);
            options.AddPolicy(RateLimitPolicies.Scim, http => RateLimitPartition.GetFixedWindowLimiter(
                http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = scimPermits, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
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
            .ConfigureResource(r => r.AddService("identityplatform-api", serviceVersion: typeof(Program).Assembly
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion))
            .WithTracing(t => t.AddAspNetCoreInstrumentation().AddHttpClientInstrumentation().AddNpgsql())
            .WithMetrics(m => m.AddAspNetCoreInstrumentation().AddHttpClientInstrumentation().AddRuntimeInstrumentationIfAvailable());
        if (!string.IsNullOrEmpty(configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]))
        {
            otel.UseOtlpExporter();
        }

        return services;
    }

    /// <summary>
    /// Serves the Angular login app (IdentityPlatform.ui, project "login") from LoginUi:RootPath at LoginUi:Path on
    /// the issuer's origin, with an index.html fallback for its routes and a CSP that lets it call this origin only.
    /// </summary>
    private static void UseLoginUi(this WebApplication app)
    {
        var options = app.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<IdentityPlatform.Protocol.Api.LoginUiOptions>>().Value;
        if (options.NormalizedPath is not { } path || string.IsNullOrWhiteSpace(options.RootPath))
        {
            return;
        }

        var root = Path.GetFullPath(options.RootPath);
        if (!File.Exists(Path.Combine(root, "index.html")))
        {
            app.Logger.LogWarning("LoginUi:RootPath {Root} has no index.html; the login app is not served.", root);
            return;
        }

        var files = new Microsoft.Extensions.FileProviders.PhysicalFileProvider(root);
        // form-action allows https (and loopback http for development): the app posts a SAML response to the service
        // provider's ACS URL, which the API checked against the client's registered URLs.
        const string csp = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; "
            + "connect-src 'self'; form-action 'self' https: http://localhost:* http://127.0.0.1:*; frame-ancestors 'none'; base-uri 'self'";
        var index = files.GetFileInfo("index.html");
        app.MapWhen(context => context.Request.Path.StartsWithSegments(path), branch =>
        {
            branch.Use(async (context, next) =>
            {
                context.Response.Headers.ContentSecurityPolicy = csp;
                await next();
            });
            branch.UseStaticFiles(new StaticFileOptions
            {
                FileProvider = files,
                RequestPath = path,
                OnPrepareResponse = ctx => ctx.Context.Response.Headers.CacheControl =
                    ctx.File.Name == "index.html" ? "no-cache" : "public, max-age=31536000, immutable",
            });
            // Client-side routes (/login/, /login/register, ...) get the app's index.html; missing assets get 404.
            branch.Run(async context =>
            {
                if (!HttpMethods.IsGet(context.Request.Method) || System.IO.Path.HasExtension(context.Request.Path.Value))
                {
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                    return;
                }

                context.Response.ContentType = "text/html; charset=utf-8";
                context.Response.Headers.CacheControl = "no-cache";
                await context.Response.SendFileAsync(index);
            });
        });
    }

    private static MeterProviderBuilder AddRuntimeInstrumentationIfAvailable(this MeterProviderBuilder builder) =>
        builder.AddMeter("System.Runtime", "Microsoft.AspNetCore.Hosting", "Microsoft.AspNetCore.Server.Kestrel", PlatformMetrics.MeterName, "Npgsql");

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
            if (context.Request.IsHttps)
            {
                // TLS usually ends at a proxy: UseForwardedHeaders makes IsHttps reflect X-Forwarded-Proto.
                headers.StrictTransportSecurity = "max-age=31536000";
            }

            headers.ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'";
            if (context.Request.Headers.TryGetValue("X-Correlation-ID", out var correlation)
                && correlation.ToString() is { Length: > 0 and <= 64 } id && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            {
                context.TraceIdentifier = id;
            }

            headers["X-Correlation-ID"] = context.TraceIdentifier;
            await next();
        });
        app.UseLoginUi();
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
