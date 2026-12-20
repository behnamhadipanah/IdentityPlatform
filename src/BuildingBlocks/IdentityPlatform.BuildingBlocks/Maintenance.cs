using IdentityPlatform.SharedKernel;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace IdentityPlatform.BuildingBlocks;

public sealed class MaintenanceOptions
{
    public const string Section = "Maintenance";

    /// <summary>How often expired rows are purged. 0 turns purging off.</summary>
    public int PurgeIntervalMinutes { get; set; } = 15;

    /// <summary>How long expired rows are kept after they expire, for investigations.</summary>
    public int PurgeGraceHours { get; set; } = 24;

    /// <summary>Rows deleted per statement, so a purge never holds long locks.</summary>
    public int PurgeBatchSize { get; set; } = 5000;
}

/// <summary>One kind of expired data a module removes; returns how many rows it deleted in one batch.</summary>
public interface IExpiredDataPurge
{
    string Name { get; }

    Task<int> PurgeBatchAsync(IServiceProvider services, DateTimeOffset cutoff, int batchSize, CancellationToken ct);
}

/// <summary>
/// Removes expired authorization codes, tokens, tickets and sessions on a timer. Without it these tables grow with every
/// sign-in (found by the soak test). Several instances may run it at once: the deletes are idempotent.
/// </summary>
public sealed partial class ExpiredDataPurger(
    IServiceScopeFactory scopes, IEnumerable<IExpiredDataPurge> purges, IClock clock, IOptions<MaintenanceOptions> options,
    ILogger<ExpiredDataPurger> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (options.Value.PurgeIntervalMinutes <= 0)
        {
            return;
        }

        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(options.Value.PurgeIntervalMinutes));
        do
        {
            try
            {
                await PurgeAsync(stoppingToken);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                LogFailed(logger, exception);
            }
        }
        while (await WaitAsync(timer, stoppingToken));
    }

    /// <summary>Runs every purge to the end. Returns rows deleted per purge.</summary>
    public async Task<IReadOnlyDictionary<string, int>> PurgeAsync(CancellationToken ct)
    {
        var cutoff = clock.UtcNow.AddHours(-Math.Max(options.Value.PurgeGraceHours, 0));
        var batchSize = Math.Max(options.Value.PurgeBatchSize, 100);
        var result = new Dictionary<string, int>();
        foreach (var purge in purges)
        {
            var total = 0;
            int deleted;
            do
            {
                await using var scope = scopes.CreateAsyncScope();
                deleted = await purge.PurgeBatchAsync(scope.ServiceProvider, cutoff, batchSize, ct);
                total += deleted;
            }
            while (deleted >= batchSize && !ct.IsCancellationRequested);

            result[purge.Name] = total;
            if (total > 0)
            {
                PlatformMetrics.PurgedRows.Add(total, new KeyValuePair<string, object?>("kind", purge.Name));
                LogPurged(logger, purge.Name, total);
            }
        }

        return result;
    }

    private static async Task<bool> WaitAsync(PeriodicTimer timer, CancellationToken ct)
    {
        try
        {
            return await timer.WaitForNextTickAsync(ct);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Purged {Count} expired {Name}")]
    private static partial void LogPurged(ILogger logger, string name, int count);

    [LoggerMessage(Level = LogLevel.Error, Message = "Expired data purge failed")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
