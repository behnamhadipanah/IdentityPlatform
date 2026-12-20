using IdentityPlatform.Audit.Application;
using IdentityPlatform.Audit.Domain;

namespace IdentityPlatform.UnitTests;

public sealed class AuditChainTests
{
    private static readonly byte[] Key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    private static AuditEvent Event(string action = "user.created", Dictionary<string, string?>? details = null, long ticks = 638_700_000_000_000_007) =>
        new(new DateTimeOffset(ticks, TimeSpan.Zero), Guid.Parse("11111111-1111-1111-1111-111111111111"), null, "user", "u1",
            action, "success", "user", "t1", "corr", details ?? new() { ["b"] = "2", ["a"] = null });

    private static List<AuditEvent> Chain(params AuditEvent[] events)
    {
        var previous = string.Empty;
        for (var i = 0; i < events.Length; i++)
        {
            events[i].Chain(i + 1, previous, string.Empty);
            var hash = AuditChain.ComputeHash(Key, previous, events[i]);
            events[i].Chain(i + 1, previous, hash);
            previous = hash;
        }

        return events.ToList();
    }

    [Fact]
    public void Canonical_form_ignores_detail_order_and_sub_microsecond_ticks()
    {
        var a = Event(details: new() { ["b"] = "2", ["a"] = null });
        var b = Event(details: new() { ["a"] = null, ["b"] = "2" }, ticks: 638_700_000_000_000_000);
        Assert.Equal(AuditChain.Canonical(a).Replace(a.Id.ToString(), "id", StringComparison.Ordinal),
            AuditChain.Canonical(b).Replace(b.Id.ToString(), "id", StringComparison.Ordinal));
        Assert.Contains("\"a\":null,\"b\":\"2\"", AuditChain.Canonical(a), StringComparison.Ordinal);
    }

    [Fact]
    public void Hash_depends_on_key_content_and_previous_hash()
    {
        var e = Event();
        var keyed = AuditChain.ComputeHash(Key, string.Empty, e);
        Assert.Equal(64, keyed.Length);
        Assert.NotEqual(keyed, AuditChain.ComputeHash(null, string.Empty, e));
        Assert.NotEqual(keyed, AuditChain.ComputeHash(Key, "00", e));
        Assert.NotEqual(keyed, AuditChain.ComputeHash(Key, string.Empty, Event(action: "user.deleted")));
        Assert.Equal(keyed, AuditChain.ComputeHash(Key, string.Empty, e));
    }

    [Fact]
    public void An_intact_chain_checks_out()
    {
        var events = Chain(Event(), Event("user.updated"), Event("user.deleted"));
        var previous = string.Empty;
        for (var i = 0; i < events.Count; i++)
        {
            Assert.Null(AuditChain.Check(Key, i + 1, previous, events[i]));
            previous = events[i].Hash!;
        }
    }

    [Fact]
    public void Changed_removed_and_reordered_events_are_found()
    {
        var events = Chain(Event(), Event("user.updated"), Event("user.deleted"));

        // A changed field (here: through a different key, as if re-hashed without it).
        Assert.Contains("changed", AuditChain.Check(new byte[32], 1, string.Empty, events[0]), StringComparison.Ordinal);
        // The middle event removed: the third no longer follows the first.
        Assert.Contains("sequence", AuditChain.Check(Key, 2, events[0].Hash!, events[2]), StringComparison.Ordinal);
        // Same sequence but wrong predecessor.
        Assert.Contains("Previous hash", AuditChain.Check(Key, 3, events[0].Hash!, events[2]), StringComparison.Ordinal);
        // Content edited after hashing.
        var tampered = Event("user.created", new() { ["b"] = "3", ["a"] = null });
        tampered.Chain(1, string.Empty, events[0].Hash!);
        Assert.Contains("changed", AuditChain.Check(Key, 1, string.Empty, tampered), StringComparison.Ordinal);
    }

    [Fact]
    public void Short_or_missing_keys_are_handled()
    {
        Assert.Null(AuditChain.ParseKey(null));
        Assert.Throws<InvalidOperationException>(() => AuditChain.ParseKey(Convert.ToBase64String(new byte[16])));
        Assert.Equal(32, AuditChain.ParseKey(Convert.ToBase64String(Key))!.Length);
    }
}
