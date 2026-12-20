using System.Net;
using IdentityPlatform.Audit.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public sealed class AuditTests(PlatformFactory factory)
{
    [Fact]
    public async Task Audit_events_cannot_be_changed_or_removed()
    {
        var admin = await Admin.CreateAsync(factory);
        await admin.CreateRealmAsync();

        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuditDbContext>();
        foreach (var sql in new[]
                 {
                     """UPDATE audit.audit_events SET "Action" = 'nothing'""",
                     "DELETE FROM audit.audit_events",
                     "TRUNCATE audit.audit_events",
                 })
        {
            var error = await Assert.ThrowsAsync<PostgresException>(() => db.Database.ExecuteSqlRawAsync(sql));
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, error.SqlState);
            Assert.Contains("append-only", error.MessageText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task The_hash_chain_verifies_and_shows_a_changed_event()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.CreateUserAsync(realm, "audited", "Audited-Pass-123");

        var verified = await admin.GetAsync("/api/v1/platform/audit-events/verify");
        Assert.True(verified.GetProperty("valid").GetBoolean());
        Assert.True(verified.GetProperty("keyed").GetBoolean());
        Assert.True(verified.GetProperty("checked").GetInt64() >= 2);

        var latest = (await admin.GetAsync("/api/v1/platform/audit-events?pageSize=1")).GetProperty("items")[0];
        var latestSequence = latest.GetProperty("sequence").GetInt64();
        Assert.True(verified.GetProperty("lastSequence").GetInt64() <= latestSequence);

        var target = (await admin.GetAsync($"{realm.Path}/audit-events?action=user.created")).GetProperty("items")[0];
        var sequence = target.GetProperty("sequence").GetInt64();

        // Someone with table ownership goes around the trigger and edits the event.
        await TamperAsync("""UPDATE audit.audit_events SET "ActorId" = 'someone-else' WHERE "Sequence" = {0}""", sequence);
        try
        {
            var broken = await admin.GetAsync("/api/v1/platform/audit-events/verify");
            Assert.False(broken.GetProperty("valid").GetBoolean());
            Assert.Equal(sequence, broken.GetProperty("firstInvalidSequence").GetInt64());
            Assert.Contains("changed", broken.GetProperty("reason").GetString(), StringComparison.Ordinal);
        }
        finally
        {
            await TamperAsync("""UPDATE audit.audit_events SET "ActorId" = {1} WHERE "Sequence" = {0}""", sequence, target.GetProperty("actorId").GetString()!);
        }

        Assert.True((await admin.GetAsync("/api/v1/platform/audit-events/verify")).GetProperty("valid").GetBoolean());
    }

    [Fact]
    public async Task Only_platform_admins_can_verify()
    {
        var anonymous = factory.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/v1/platform/audit-events/verify")).StatusCode);
    }

    private async Task TamperAsync(string sql, params object[] parameters)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuditDbContext>();
        await using var transaction = await db.Database.BeginTransactionAsync();
        await db.Database.ExecuteSqlRawAsync("ALTER TABLE audit.audit_events DISABLE TRIGGER audit_events_append_only");
        await db.Database.ExecuteSqlRawAsync(sql, parameters);
        await db.Database.ExecuteSqlRawAsync("ALTER TABLE audit.audit_events ENABLE TRIGGER audit_events_append_only");
        await transaction.CommitAsync();
    }
}
